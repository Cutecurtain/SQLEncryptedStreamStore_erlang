%%%-------------------------------------------------------------------
%% @doc Key state machine, SQL loader, and the adapter behaviour.
%%
%% Frozen adapter contract. A dialect implements this and nothing else.
%% It does not encrypt, does not call `sql_stream_store`, and does not
%% return `shredded`.
%%
%% ```
%% -callback exec(term(), binary(), [param()]) ->
%%     {ok, rows()} | {ok, non_neg_integer()} | duplicate | {error, term()}.
%% -callback exec_script(term(), binary()) -> ok | {error, term()}.
%% ```
%%
%% `param()` is `{text, binary()} | {bytes, binary()} | {int, integer()}`.
%% `rows()` is a list of lists. Cells are `binary()`, `integer()`,
%% `boolean()`, or `null`. Unique violation is the atom `duplicate`,
%% not `{error, duplicate}`. No row from `select_key` is `{ok, []}`.
%% The atom `shredded` is returned here, never by an adapter.
%%
%% `start_link/1` is not a callback. Every adapter returns
%% `{ok, {keys, Module, State}}`. `State` is a map the machine can
%% read. It contains `app`, the dialect application, and `schema`
%% when the SQL file uses `__schema__`. This module does not name a
%% dialect. It loads `filename:join(code:priv_dir(App),
%% "stream_encryption_keys.sql")`. A bare pid is not a map. Do not
%% `maps:get` it. The connection stays inside the adapter process.
%%
%% SQL is split on lines that are exactly `-- op: <name>`. Ops:
%% `ensure`, `insert_key`, `select_key`, `link_internal`,
%% `delete_original`, `delete_internal`, `update_key`, `list_keys`.
%% `select_key` columns, in order: `key_material`, `algorithm`,
%% `wrapped`. `list_keys` columns: `id_original`, `key_material`,
%% `algorithm`, `wrapped`. A schema name is substituted for
%% `__schema__` only when it matches `^[A-Za-z_][A-Za-z0-9_]*$`.
%%
%% Bind order:
%%
%% * `insert_key` — `{text, Id}, {bytes, Key}, {text, <<"AES-256-GCM">>}`
%% * `select_key`, `link_internal`, `delete_original` — `{text, Id}`
%% * `delete_internal` — `{int, IdInternal}`
%% * `update_key` — `{bytes, Key}, {text, Alg}, {int, 0|1}, {text, Id}`
%%   MySQL and SQL Server bind `?` in statement order. The id is last.
%% * `list_keys` — none
%%
%% A successful key returned to the wrapper is the unwrapped 32-byte
%% DEK. On disk, `wrapped = false` is still a 1.1.0 row. There is no
%% DEK cache. SQLStreamStore tables are not read here.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_keys).

-export([
    ensure_schema/1,
    get_or_create/2,
    get_or_create/3,
    read_key/2,
    read_key/3,
    link_internal/2,
    delete_original/2,
    delete_internal/2,
    bind_stream/4,
    ensure_group/3,
    shred_group/2,
    migrate_keys/3,
    rotate_keys/2,
    lookup_bind/2,
    delete_bind/2,
    enable_strict/1,
    group_row_id/1,
    split_script/1,
    apply_schema/2
]).

-export_type([keys/0, param/0, rows/0, cell/0, dek/0, ctx/0]).

-callback exec(term(), binary(), [param()]) ->
    {ok, rows()} | {ok, non_neg_integer()} | duplicate | {error, term()}.
-callback exec_script(term(), binary()) -> ok | {error, term()}.

-type keys() :: {keys, module(), term()}.
-type param() :: {text, binary()} | {bytes, binary()} | {int, integer()}.
-type cell() :: binary() | integer() | boolean() | null.
-type rows() :: [[cell()]].
-type dek() :: #{
    key_material := binary(),
    algorithm := binary(),
    wrapped := boolean()
}.
-type ctx() :: #{
    provider => sql_stream_store_crypto_key_provider:provider() | undefined,
    group => binary() | undefined
}.

-define(ALG, <<"AES-256-GCM">>).
-define(SCHEMA_RE, <<"^[A-Za-z_][A-Za-z0-9_]*$">>).
-define(GROUP_PREFIX, <<"$kek:">>).
-define(BIND_PREFIX, <<"$bind:">>).
-define(BIND_ALG, <<"GROUP-BIND">>).
-define(STRICT_ID, <<"$strict">>).
-define(STRICT_ALG, <<"STRICT">>).
%% In the persistent_term key. A later patch that changes
%% priv/stream_encryption_keys.sql or this parser bumps this literal
%% so the old term misses. Do not clear the term from code_change.
-define(SQL_CACHE_GENERATION, 2).

-spec ensure_schema(keys()) -> ok | {error, {schema, term()}}.
ensure_schema({keys, sql_stream_store_crypto_keys_memory, Tab}) ->
    sql_stream_store_crypto_keys_memory:ensure_schema(Tab);
ensure_schema({keys, Mod, State} = Keys) ->
    case statement(Keys, ensure) of
        {ok, Sql} ->
            case Mod:exec_script(State, Sql) of
                ok ->
                    ok;
                {error, Reason} ->
                    {error, {schema, Reason}}
            end;
        {error, Reason} ->
            {error, {schema, Reason}}
    end.

-spec get_or_create(keys(), binary()) -> {ok, dek()} | {error, term()}.
get_or_create(Keys, Id) ->
    get_or_create(Keys, Id, #{}).

-spec get_or_create(keys(), binary(), ctx()) -> {ok, dek()} | {error, term()}.
get_or_create(Keys, Id, Ctx) when is_binary(Id), is_map(Ctx) ->
    case reserved(Id) of
        true ->
            {error, {reserved_stream_id, Id}};
        false ->
            do_get_or_create(Keys, Id, Ctx)
    end;
get_or_create(_Keys, Id, _Ctx) ->
    {error, {bad_id, Id}}.

-spec read_key(keys(), binary()) -> {ok, dek()} | shredded | {error, term()}.
read_key(Keys, Id) ->
    read_key(Keys, Id, #{}).

-spec read_key(keys(), binary(), ctx()) -> {ok, dek()} | shredded | {error, term()}.
read_key(Keys, Id, Ctx) when is_binary(Id), is_map(Ctx) ->
    case reserved(Id) of
        true ->
            {error, {reserved_stream_id, Id}};
        false ->
            case select_rows(Keys, Id) of
                {ok, []} ->
                    shredded;
                {ok, [[RowKey, Alg, Wrapped]]} ->
                    open_row(Keys, Id, RowKey, Alg, Wrapped, Ctx);
                {ok, _Other} ->
                    {error, bad_key_row};
                {error, _} = Error ->
                    Error
            end
    end.

-spec link_internal(keys(), binary()) -> ok | {error, term()}.
link_internal({keys, sql_stream_store_crypto_keys_memory, Tab}, Id) when is_binary(Id) ->
    sql_stream_store_crypto_keys_memory:link_internal(Tab, Id);
link_internal(Keys, Id) when is_binary(Id) ->
    exec_ok(Keys, link_internal, [{text, Id}]).

-spec delete_original(keys(), binary()) -> ok | {error, term()}.
delete_original(Keys, Id) when is_binary(Id) ->
    case reserved(Id) of
        true ->
            {error, {reserved_stream_id, Id}};
        false ->
            delete_row(Keys, Id)
    end;
delete_original(_Keys, Id) ->
    {error, {bad_id, Id}}.

-spec delete_internal(keys(), integer()) -> ok | {error, term()}.
delete_internal({keys, sql_stream_store_crypto_keys_memory, Tab}, Id) when is_integer(Id) ->
    sql_stream_store_crypto_keys_memory:delete_internal(Tab, Id);
delete_internal(Keys, Id) when is_integer(Id) ->
    exec_ok(Keys, delete_internal, [{int, Id}]).

-spec bind_stream(keys(), binary(), binary(), ctx()) -> ok | {error, term()}.
bind_stream(Keys, StreamId, GroupId, Ctx)
    when is_binary(StreamId), is_binary(GroupId), is_map(Ctx) ->
    case {reserved(StreamId), provider_of(Ctx)} of
        {true, _} ->
            {error, {reserved_stream_id, StreamId}};
        {_, undefined} ->
            {error, key_provider_required};
        {_, _Provider} ->
            case ensure_group(Keys, GroupId, Ctx) of
                ok ->
                    case persist_bind(Keys, StreamId, GroupId) of
                        ok ->
                            rewrap_existing(Keys, StreamId, GroupId, Ctx);
                        {error, _} = Error ->
                            Error
                    end;
                {error, _} = Error ->
                    Error
            end
    end.

-spec ensure_group(keys(), binary(), ctx()) -> ok | {error, term()}.
ensure_group(Keys, GroupId, Ctx) when is_binary(GroupId), is_map(Ctx) ->
    case {provider_of(Ctx), valid_group(GroupId)} of
        {undefined, _} ->
            {error, key_provider_required};
        {_, false} ->
            {error, {bad_group, GroupId}};
        {Provider, true} ->
            RowId = group_row_id(GroupId),
            case select_rows(Keys, RowId) of
                {ok, []} ->
                    insert_group(Keys, GroupId, Provider);
                {ok, [[_Key, _Alg, _Wrapped]]} ->
                    ok;
                {ok, _Other} ->
                    {error, bad_key_row};
                {error, _} = Error ->
                    Error
            end
    end.

-spec shred_group(keys(), binary()) -> ok | {error, term()}.
shred_group(Keys, GroupId) when is_binary(GroupId) ->
    case valid_group(GroupId) of
        false ->
            {error, {bad_group, GroupId}};
        true ->
            delete_row(Keys, group_row_id(GroupId))
    end.

-spec lookup_bind(keys(), binary()) -> {ok, binary()} | undefined.
lookup_bind(Keys, StreamId) when is_binary(StreamId) ->
    case reserved(StreamId) of
        true ->
            undefined;
        false ->
            case select_rows(Keys, bind_row_id(StreamId)) of
                {ok, [[GroupId, ?BIND_ALG, _Wrapped]]}
                    when is_binary(GroupId), byte_size(GroupId) > 0 ->
                    {ok, GroupId};
                _ ->
                    undefined
            end
    end.

-spec delete_bind(keys(), binary()) -> ok | {error, term()}.
delete_bind(Keys, StreamId) when is_binary(StreamId) ->
    case reserved(StreamId) of
        true ->
            {error, {reserved_stream_id, StreamId}};
        false ->
            delete_row(Keys, bind_row_id(StreamId))
    end.

-spec enable_strict(keys()) -> ok | {error, term()}.
enable_strict(Keys) ->
    case select_rows(Keys, ?STRICT_ID) of
        {ok, [[_Material, _Alg, _Wrapped]]} ->
            ok;
        {ok, []} ->
            case insert_meta(Keys, ?STRICT_ID, <<1>>, ?STRICT_ALG) of
                ok ->
                    ok;
                duplicate ->
                    ok;
                {error, _} = Error ->
                    Error
            end;
        {ok, _Other} ->
            {error, bad_key_row};
        {error, _} = Error ->
            Error
    end.

-spec migrate_keys(keys(), ctx(), fun((binary()) -> binary() | undefined)) ->
    {ok, #{wrapped := non_neg_integer(), skipped := non_neg_integer()}} | {error, term()}.
migrate_keys(Keys, Ctx, GroupFun) when is_map(Ctx), is_function(GroupFun, 1) ->
    case provider_of(Ctx) of
        undefined ->
            {error, key_provider_required};
        _Provider ->
            case list_rows(Keys) of
                {ok, Rows} ->
                    migrate_rows(Keys, Ctx, GroupFun, Rows, 0, 0);
                {error, _} = Error ->
                    Error
            end
    end.

-spec rotate_keys(keys(), ctx()) ->
    {ok, #{rewrapped := non_neg_integer()}} | {error, term()}.
rotate_keys(Keys, Ctx) when is_map(Ctx) ->
    case provider_of(Ctx) of
        undefined ->
            {error, key_provider_required};
        _Provider ->
            case list_rows(Keys) of
                {ok, Rows} ->
                    rotate_rows(Keys, Ctx, Rows, 0);
                {error, _} = Error ->
                    Error
            end
    end.

-spec group_row_id(binary()) -> binary().
group_row_id(GroupId) when is_binary(GroupId) ->
    <<?GROUP_PREFIX/binary, GroupId/binary>>.

%% Split on lines that are exactly `-- op: <name>`. A trailing CR is
%% ignored. The op line itself is not part of the statement.
-spec split_script(binary()) -> {ok, #{atom() => binary()}} | {error, term()}.
split_script(Bin) when is_binary(Bin) ->
    split_lines(binary:split(Bin, <<"\n">>, [global]), undefined, [], #{}).

-spec apply_schema(binary(), binary() | undefined) -> {ok, binary()} | {error, term()}.
apply_schema(Sql, undefined) when is_binary(Sql) ->
    case binary:match(Sql, <<"__schema__">>) of
        nomatch ->
            {ok, Sql};
        _ ->
            {error, {invalid_schema, undefined}}
    end;
apply_schema(Sql, Schema) when is_binary(Sql), is_binary(Schema) ->
    case re:run(Schema, ?SCHEMA_RE, [{capture, none}]) of
        match ->
            {ok, binary:replace(Sql, <<"__schema__">>, Schema, [global])};
        nomatch ->
            {error, {invalid_schema, Schema}}
    end;
apply_schema(Sql, Schema) when is_binary(Sql) ->
    {error, {invalid_schema, Schema}}.

do_get_or_create(Keys, Id, Ctx) ->
    case read_key(Keys, Id, Ctx) of
        {ok, Dek} ->
            {ok, Dek};
        shredded ->
            insert_new(Keys, Id, Ctx);
        {error, _} = Error ->
            Error
    end.

insert_new(Keys, Id, Ctx) ->
    Dek = crypto:strong_rand_bytes(32),
    case wrap_stream(Keys, Id, Dek, Ctx) of
        {ok, Material, Wrapped} ->
            insert_material(Keys, Id, Material, Wrapped, Ctx);
        {error, _} = Error ->
            Error
    end.

insert_material({keys, sql_stream_store_crypto_keys_memory, Tab} = Keys, Id, Material, Wrapped, Ctx) ->
    case sql_stream_store_crypto_keys_memory:insert_row(Tab, Id, Material, ?ALG, Wrapped) of
        ok ->
            dek_map(unwrap_or_plain(Material, Wrapped, Id, Ctx, Keys));
        duplicate ->
            existing_after_race(Keys, Id, Ctx)
    end;
insert_material(Keys, Id, Material, Wrapped, Ctx) ->
    Params = [{text, Id}, {bytes, Material}, {text, ?ALG}],
    case exec_op(Keys, insert_key, Params) of
        {ok, [[_RowKey, _Alg, _Flag]]} ->
            after_insert(Keys, Id, Material, Wrapped, Ctx);
        {ok, []} ->
            existing_after_race(Keys, Id, Ctx);
        {ok, N} when is_integer(N), N >= 0 ->
            existing_after_race(Keys, Id, Ctx);
        duplicate ->
            existing_after_race(Keys, Id, Ctx);
        {error, _} = Error ->
            Error;
        Other ->
            {error, {unexpected_exec, Other}}
    end.

after_insert(Keys, Id, Material, true, Ctx) ->
    case update_row(Keys, Id, Material, ?ALG, true) of
        ok ->
            dek_map(unwrap_or_plain(Material, true, Id, Ctx, Keys));
        {error, _} = Error ->
            Error
    end;
after_insert(Keys, Id, Material, false, Ctx) ->
    dek_map(unwrap_or_plain(Material, false, Id, Ctx, Keys)).

existing_after_race(Keys, Id, Ctx) ->
    case read_key(Keys, Id, Ctx) of
        shredded ->
            {error, {missing_after_duplicate, Id}};
        Other ->
            Other
    end.

wrap_stream(Keys, Id, Dek, Ctx) ->
    case {provider_of(Ctx), maps:get(group, Ctx, undefined)} of
        {undefined, _} ->
            {error, key_provider_required};
        {Provider, undefined} ->
            Aad = sql_stream_store_crypto_wrap:dek_aad(Id),
            case call_provider(Provider, wrap, [Dek, Aad]) of
                {ok, Blob} ->
                    {ok, Blob, true};
                {error, _} = Error ->
                    Error
            end;
        {Provider, GroupId} ->
            case ensure_group(Keys, GroupId, Ctx#{group => undefined}) of
                ok ->
                    wrap_under_group(Keys, Id, Dek, GroupId, Provider, Ctx);
                {error, _} = Error ->
                    Error
            end
    end.

unwrap_or_plain(Material, false, _Id, _Ctx, Keys) when byte_size(Material) =:= 32 ->
    plain_or_strict(Keys, Material);
unwrap_or_plain(Material, _Wrapped, Id, Ctx, Keys) ->
    unwrap_material(Keys, Id, Material, Ctx).

open_row(Keys, Id, RowKey, Alg, Wrapped, Ctx) ->
    case classify(RowKey, Alg, Wrapped) of
        {plain, Dek} ->
            case plain_or_strict(Keys, Dek) of
                {ok, Plain} ->
                    {ok, #{key_material => Plain, algorithm => ?ALG, wrapped => false}};
                {error, _} = Error ->
                    Error
            end;
        wrap ->
            case unwrap_material(Keys, Id, RowKey, Ctx) of
                {ok, Dek} ->
                    {ok, #{key_material => Dek, algorithm => ?ALG, wrapped => false}};
                shredded ->
                    shredded;
                {error, _} = Error ->
                    Error
            end;
        {error, _} = Error ->
            Error
    end.

plain_or_strict(Keys, Dek) ->
    case strict_on(Keys) of
        true ->
            {error, unwrapped_key_rejected};
        false ->
            {ok, Dek}
    end.

strict_on(Keys) ->
    case select_rows(Keys, ?STRICT_ID) of
        {ok, [[_Material, _Alg, _Wrapped]]} ->
            true;
        _ ->
            false
    end.

classify(Key, ?ALG, false) when is_binary(Key), byte_size(Key) =:= 32 ->
    {plain, Key};
classify(Key, ?ALG, _Wrapped) when is_binary(Key) ->
    case sql_stream_store_crypto_wrap:is_wrap(Key) of
        true ->
            wrap;
        false when byte_size(Key) =:= 32 ->
            {plain, Key};
        false ->
            {error, bad_key_row}
    end;
classify(_Key, Alg, _Wrapped) when Alg =/= ?ALG ->
    {error, unsupported_algorithm};
classify(_Key, _Alg, _Wrapped) ->
    {error, bad_key_row}.

unwrap_material(Keys, Id, Material, Ctx) ->
    case provider_of(Ctx) of
        undefined ->
            {error, key_provider_required};
        Provider ->
            case sql_stream_store_crypto_wrap:decode(Material) of
                {ok, #{group := undefined}} ->
                    Aad = sql_stream_store_crypto_wrap:dek_aad(Id),
                    unwrap_master(Provider, Material, Aad);
                {ok, #{group := GroupId}} ->
                    unwrap_grouped(Keys, Id, Material, GroupId, Provider, Ctx);
                {error, _} ->
                    {error, decrypt_failed}
            end
    end.

unwrap_grouped(Keys, Id, Material, GroupId, Provider, _Ctx) ->
    case select_rows(Keys, group_row_id(GroupId)) of
        {ok, []} ->
            shredded;
        {ok, [[GroupBlob, _Alg, _Wrapped]]} ->
            case unwrap_master(Provider, GroupBlob, sql_stream_store_crypto_wrap:kek_aad(GroupId)) of
                {ok, GroupKey} ->
                    open_with_key(GroupKey, Material, sql_stream_store_crypto_wrap:dek_aad(Id, GroupId));
                {error, _} = Error ->
                    Error
            end;
        {ok, _Other} ->
            {error, bad_key_row};
        {error, _} = Error ->
            Error
    end.

unwrap_master({provider, Mod, State}, Blob, Aad) ->
    case Mod:unwrap(State, Blob, Aad) of
        {ok, Plain} when is_binary(Plain), byte_size(Plain) =:= 32 ->
            {ok, Plain};
        {ok, _} ->
            {error, decrypt_failed};
        {error, _} = Error ->
            Error
    end.

open_with_key(Key, Blob, Aad) ->
    case sql_stream_store_crypto_wrap:decode(Blob) of
        {ok, #{nonce := Nonce, cipher := Cipher, tag := Tag}} ->
            try crypto:crypto_one_time_aead(aes_256_gcm, Key, Nonce, Cipher, Aad, Tag, false) of
                Plain when is_binary(Plain), byte_size(Plain) =:= 32 ->
                    {ok, Plain};
                _ ->
                    {error, decrypt_failed}
            catch
                _:_ ->
                    {error, decrypt_failed}
            end;
        {error, _} ->
            {error, decrypt_failed}
    end.

insert_group(Keys, GroupId, Provider) ->
    GroupKey = crypto:strong_rand_bytes(32),
    Aad = sql_stream_store_crypto_wrap:kek_aad(GroupId),
    case call_provider(Provider, wrap, [GroupKey, Aad]) of
        {ok, Blob} ->
            RowId = group_row_id(GroupId),
            case insert_raw(Keys, RowId, Blob) of
                ok ->
                    update_row(Keys, RowId, Blob, ?ALG, true);
                duplicate ->
                    ok;
                {error, _} = Error ->
                    Error
            end;
        {error, _} = Error ->
            Error
    end.

insert_raw({keys, sql_stream_store_crypto_keys_memory, Tab}, Id, Material) ->
    sql_stream_store_crypto_keys_memory:insert_row(Tab, Id, Material, ?ALG, true);
insert_raw(Keys, Id, Material) ->
    Params = [{text, Id}, {bytes, Material}, {text, ?ALG}],
    case exec_op(Keys, insert_key, Params) of
        {ok, [[_, _, _]]} ->
            ok;
        {ok, []} ->
            duplicate;
        {ok, N} when is_integer(N), N >= 0 ->
            duplicate;
        duplicate ->
            duplicate;
        {error, _} = Error ->
            Error;
        Other ->
            {error, {unexpected_exec, Other}}
    end.

rewrap_existing(Keys, StreamId, GroupId, Ctx) ->
    case select_rows(Keys, StreamId) of
        {ok, []} ->
            ok;
        {ok, [[RowKey, Alg, Wrapped]]} ->
            case open_row(Keys, StreamId, RowKey, Alg, Wrapped, Ctx) of
                {ok, #{key_material := Dek}} ->
                    Provider = provider_of(Ctx),
                    case wrap_under_group(Keys, StreamId, Dek, GroupId, Provider, Ctx) of
                        {ok, Blob, true} ->
                            update_row(Keys, StreamId, Blob, ?ALG, true);
                        {error, _} = Error ->
                            Error
                    end;
                shredded ->
                    ok;
                {error, _} = Error ->
                    Error
            end;
        {ok, _Other} ->
            {error, bad_key_row};
        {error, _} = Error ->
            Error
    end.

wrap_under_group(Keys, Id, Dek, GroupId, Provider, _Ctx) ->
    case select_rows(Keys, group_row_id(GroupId)) of
        {ok, []} ->
            {error, {missing_group, GroupId}};
        {ok, [[GroupBlob, _Alg, _Wrapped]]} ->
            case unwrap_master(Provider, GroupBlob, sql_stream_store_crypto_wrap:kek_aad(GroupId)) of
                {ok, GroupKey} ->
                    Kid = call_provider(Provider, current_kid, []),
                    Aad = sql_stream_store_crypto_wrap:dek_aad(Id, GroupId),
                    case sql_stream_store_crypto_wrap:encode(GroupKey, Dek, Aad, Kid, GroupId) of
                        {ok, Blob} ->
                            {ok, Blob, true};
                        {error, _} = Error ->
                            Error
                    end;
                {error, _} = Error ->
                    Error
            end;
        {ok, _Other} ->
            {error, bad_key_row};
        {error, _} = Error ->
            Error
    end.

migrate_rows(_Keys, _Ctx, _GroupFun, [], Wrapped, Skipped) ->
    {ok, #{wrapped => Wrapped, skipped => Skipped}};
migrate_rows(Keys, Ctx, GroupFun, [[Id, Material, Alg, Flag] | Rest], Wrapped, Skipped) ->
    case reserved(Id) of
        true ->
            migrate_rows(Keys, Ctx, GroupFun, Rest, Wrapped, Skipped + 1);
        false ->
            case classify(Material, Alg, truthy(Flag)) of
                {plain, Dek} ->
                    Group = GroupFun(Id),
                    Ctx1 = Ctx#{group => Group},
                    case wrap_stream(Keys, Id, Dek, Ctx1) of
                        {ok, Blob, true} ->
                            case update_row(Keys, Id, Blob, ?ALG, true) of
                                ok ->
                                    migrate_rows(Keys, Ctx, GroupFun, Rest, Wrapped + 1, Skipped);
                                {error, _} = Error ->
                                    Error
                            end;
                        {error, _} = Error ->
                            Error
                    end;
                wrap ->
                    migrate_rows(Keys, Ctx, GroupFun, Rest, Wrapped, Skipped + 1);
                {error, _} = Error ->
                    Error
            end
    end;
migrate_rows(_Keys, _Ctx, _GroupFun, [_Other | _], _Wrapped, _Skipped) ->
    {error, bad_key_row}.

rotate_rows(_Keys, _Ctx, [], N) ->
    {ok, #{rewrapped => N}};
rotate_rows(Keys, Ctx, [[Id, Material, Alg, Flag] | Rest], N) ->
    case reserved_meta(Id) of
        true ->
            rotate_rows(Keys, Ctx, Rest, N);
        false ->
            case classify(Material, Alg, truthy(Flag)) of
                {plain, _} ->
                    rotate_rows(Keys, Ctx, Rest, N);
                wrap ->
                    case rotate_one(Keys, Ctx, Id, Material) of
                        ok ->
                            rotate_rows(Keys, Ctx, Rest, N + 1);
                        {error, _} = Error ->
                            Error
                    end;
                {error, _} = Error ->
                    Error
            end
    end;
rotate_rows(_Keys, _Ctx, [_Other | _], _N) ->
    {error, bad_key_row}.

rotate_one(Keys, Ctx, Id, Material) ->
    Provider = provider_of(Ctx),
    case reserved_group(Id) of
        {ok, GroupId} ->
            case unwrap_master(Provider, Material, sql_stream_store_crypto_wrap:kek_aad(GroupId)) of
                {ok, GroupKey} ->
                    Aad = sql_stream_store_crypto_wrap:kek_aad(GroupId),
                    rewrap_master(Keys, Id, GroupKey, Aad, Provider, undefined);
                {error, _} = Error ->
                    Error
            end;
        false ->
            case sql_stream_store_crypto_wrap:decode(Material) of
                {ok, #{group := undefined}} ->
                    case unwrap_master(Provider, Material, sql_stream_store_crypto_wrap:dek_aad(Id)) of
                        {ok, Dek} ->
                            rewrap_master(
                                Keys,
                                Id,
                                Dek,
                                sql_stream_store_crypto_wrap:dek_aad(Id),
                                Provider,
                                undefined
                            );
                        {error, _} = Error ->
                            Error
                    end;
                {ok, #{group := GroupId}} ->
                    case unwrap_grouped(Keys, Id, Material, GroupId, Provider, Ctx) of
                        {ok, Dek} ->
                            case wrap_under_group(Keys, Id, Dek, GroupId, Provider, Ctx) of
                                {ok, Blob, true} ->
                                    update_row(Keys, Id, Blob, ?ALG, true);
                                {error, _} = Error ->
                                    Error
                            end;
                        shredded ->
                            ok;
                        {error, _} = Error ->
                            Error
                    end;
                {error, _} ->
                    {error, decrypt_failed}
            end
    end.

rewrap_master(Keys, Id, Plain, Aad, Provider, Group) ->
    Kid = call_provider(Provider, current_kid, []),
    %% Providers wrap. They do not export the master key bytes.
    case call_provider(Provider, wrap, [Plain, Aad]) of
        {ok, Blob} ->
            _ = {Kid, Group},
            update_row(Keys, Id, Blob, ?ALG, true);
        {error, _} = Error ->
            Error
    end.

update_row({keys, sql_stream_store_crypto_keys_memory, Tab}, Id, Material, Alg, Wrapped) ->
    sql_stream_store_crypto_keys_memory:update_row(Tab, Id, Material, Alg, Wrapped);
update_row(Keys, Id, Material, Alg, Wrapped) ->
    Flag = case Wrapped of
        true -> 1;
        false -> 0
    end,
    exec_ok(Keys, update_key, [{bytes, Material}, {text, Alg}, {int, Flag}, {text, Id}]).

list_rows({keys, sql_stream_store_crypto_keys_memory, Tab}) ->
    sql_stream_store_crypto_keys_memory:list_rows(Tab);
list_rows(Keys) ->
    case exec_op(Keys, list_keys, []) of
        {ok, Rows} when is_list(Rows) ->
            {ok, normalize_list(Rows)};
        {error, _} = Error ->
            Error;
        Other ->
            {error, {unexpected_exec, Other}}
    end.

normalize_list(Rows) ->
    [normalize_list_row(Row) || Row <- Rows].

normalize_list_row([Id, Key, Alg, Wrapped]) ->
    [as_bin(Id), as_bin(Key), as_bin(Alg), Wrapped];
normalize_list_row(Row) ->
    Row.

as_bin(Bin) when is_binary(Bin) ->
    Bin;
as_bin(List) when is_list(List) ->
    iolist_to_binary(List);
as_bin(Other) ->
    Other.

select_rows({keys, sql_stream_store_crypto_keys_memory, Tab}, Id) ->
    sql_stream_store_crypto_keys_memory:select(Tab, Id);
select_rows(Keys, Id) ->
    exec_op(Keys, select_key, [{text, Id}]).

exec_ok(Keys, Op, Params) ->
    case exec_op(Keys, Op, Params) of
        {ok, _} ->
            ok;
        duplicate ->
            {error, {unexpected_duplicate, Op}};
        {error, _} = Error ->
            Error;
        Other ->
            {error, {unexpected_exec, Other}}
    end.

exec_op({keys, Mod, State} = Keys, Op, Params) ->
    case statement(Keys, Op) of
        {ok, Sql} ->
            Mod:exec(State, Sql, Params);
        {error, _} = Error ->
            Error
    end.

statement(Keys, Op) ->
    case load(Keys) of
        {ok, Ops} ->
            case maps:find(Op, Ops) of
                {ok, Sql} ->
                    {ok, Sql};
                error ->
                    {error, {missing_op, Op}}
            end;
        {error, _} = Error ->
            Error
    end.

load({keys, _Mod, State}) ->
    case app_of(State) of
        {ok, App} ->
            load_app(App, schema_of(State));
        {error, _} = Error ->
            Error
    end.

%% A bare pid is not a map. Do not call `maps:get` on it.
app_of(State) when is_map(State) ->
    case maps:find(app, State) of
        {ok, App} when is_atom(App) ->
            {ok, App};
        {ok, Other} ->
            {error, {missing_app, Other}};
        error ->
            {error, {missing_app, State}}
    end;
app_of(State) ->
    {error, {missing_app, State}}.

schema_of(State) when is_map(State) ->
    maps:get(schema, State, undefined);
schema_of(_State) ->
    undefined.

load_app(App, Schema) ->
    Key = {?MODULE, ?SQL_CACHE_GENERATION, App, Schema},
    case persistent_term:get(Key, undefined) of
        undefined ->
            case read_app(App, Schema) of
                {ok, Ops} = Ok ->
                    persistent_term:put(Key, Ops),
                    Ok;
                {error, _} = Error ->
                    Error
            end;
        Ops ->
            {ok, Ops}
    end.

read_app(App, Schema) when is_atom(App) ->
    case load_application(App) of
        ok ->
            case code:priv_dir(App) of
                Priv when is_list(Priv) ->
                    Path = filename:join(Priv, "stream_encryption_keys.sql"),
                    case file:read_file(Path) of
                        {ok, Bin} ->
                            prepare(Bin, Schema);
                        {error, Reason} ->
                            {error, {script_not_found, Path, Reason}}
                    end;
                {error, Reason} ->
                    {error, {priv_dir, Reason}}
            end;
        {error, _} = Error ->
            Error
    end.

load_application(App) ->
    case application:load(App) of
        ok ->
            ok;
        {error, {already_loaded, App}} ->
            ok;
        {error, Reason} ->
            {error, {priv_dir, Reason}}
    end.

prepare(Bin, Schema) ->
    case split_script(Bin) of
        {ok, Ops} ->
            case missing_op(Ops) of
                ok ->
                    apply_ops(Ops, Schema);
                {error, _} = Error ->
                    Error
            end;
        {error, _} = Error ->
            Error
    end.

missing_op(Ops) ->
    Required = [
        ensure, insert_key, select_key, link_internal,
        delete_original, delete_internal, update_key, list_keys
    ],
    case [Op || Op <- Required, not maps:is_key(Op, Ops)] of
        [] ->
            ok;
        [Op | _] ->
            {error, {missing_op, Op}}
    end.

apply_ops(Ops, Schema) ->
    apply_ops(maps:to_list(Ops), Schema, #{}).

apply_ops([], _Schema, Acc) ->
    {ok, Acc};
apply_ops([{Op, Sql} | Rest], Schema, Acc) ->
    case apply_schema(Sql, Schema) of
        {ok, Sql1} ->
            apply_ops(Rest, Schema, Acc#{Op => Sql1});
        {error, _} = Error ->
            Error
    end.

split_lines([], Op, Acc, Map) ->
    case store(Map, Op, Acc) of
        {error, _} = Error ->
            Error;
        Map1 ->
            {ok, Map1}
    end;
split_lines([Line0 | Rest], Op, Acc, Map) ->
    Line = strip_cr(Line0),
    case Line of
        <<"-- op: ", Name/binary>> ->
            case store(Map, Op, Acc) of
                {error, _} = Error ->
                    Error;
                Map1 ->
                    case op_atom(string:trim(Name)) of
                        {ok, Atom} ->
                            split_lines(Rest, Atom, [], Map1);
                        {error, _} = Error ->
                            Error
                    end
            end;
        _ ->
            split_lines(Rest, Op, [Line | Acc], Map)
    end.

store(Map, undefined, _Acc) ->
    Map;
store(Map, Op, Acc) ->
    case maps:is_key(Op, Map) of
        true ->
            {error, {duplicate_op, Op}};
        false ->
            Map#{Op => iolist_to_binary(lists:join(<<"\n">>, lists:reverse(Acc)))}
    end.

op_atom(<<"ensure">>) ->
    {ok, ensure};
op_atom(<<"insert_key">>) ->
    {ok, insert_key};
op_atom(<<"select_key">>) ->
    {ok, select_key};
op_atom(<<"link_internal">>) ->
    {ok, link_internal};
op_atom(<<"delete_original">>) ->
    {ok, delete_original};
op_atom(<<"delete_internal">>) ->
    {ok, delete_internal};
op_atom(<<"update_key">>) ->
    {ok, update_key};
op_atom(<<"list_keys">>) ->
    {ok, list_keys};
op_atom(Name) ->
    {error, {unknown_op, Name}}.

strip_cr(<<>>) ->
    <<>>;
strip_cr(Line) ->
    case binary:last(Line) of
        $\r ->
            binary:part(Line, 0, byte_size(Line) - 1);
        _ ->
            Line
    end.

provider_of(Ctx) ->
    maps:get(provider, Ctx, undefined).

call_provider({provider, Mod, State}, Fun, Args) ->
    apply(Mod, Fun, [State | Args]).

dek_map({ok, Dek}) ->
    {ok, #{key_material => Dek, algorithm => ?ALG, wrapped => false}};
dek_map({error, _} = Error) ->
    Error;
dek_map(shredded) ->
    {error, shredded}.

%% Only the rows this library writes for itself. A caller stream such
%% as `$foo` is an ordinary stream and stays readable.
reserved(<<"$kek:", _/binary>>) ->
    true;
reserved(<<"$bind:", _/binary>>) ->
    true;
reserved(<<"$strict">>) ->
    true;
reserved(_) ->
    false.

reserved_meta(<<"$bind:", _/binary>>) ->
    true;
reserved_meta(<<"$strict">>) ->
    true;
reserved_meta(_) ->
    false.

bind_row_id(StreamId) ->
    Hash = binary:encode_hex(crypto:hash(sha256, StreamId)),
    <<?BIND_PREFIX/binary, Hash/binary>>.

persist_bind(Keys, StreamId, GroupId) ->
    RowId = bind_row_id(StreamId),
    case insert_meta(Keys, RowId, GroupId, ?BIND_ALG) of
        ok ->
            ok;
        duplicate ->
            update_row(Keys, RowId, GroupId, ?BIND_ALG, false);
        {error, _} = Error ->
            Error
    end.

insert_meta({keys, sql_stream_store_crypto_keys_memory, Tab}, Id, Material, Alg) ->
    sql_stream_store_crypto_keys_memory:insert_row(Tab, Id, Material, Alg, false);
insert_meta(Keys, Id, Material, Alg) ->
    Params = [{text, Id}, {bytes, Material}, {text, Alg}],
    case exec_op(Keys, insert_key, Params) of
        {ok, [[_, _, _]]} ->
            ok;
        {ok, []} ->
            duplicate;
        {ok, N} when is_integer(N), N >= 0 ->
            duplicate;
        duplicate ->
            duplicate;
        {error, _} = Error ->
            Error;
        Other ->
            {error, {unexpected_exec, Other}}
    end.

delete_row({keys, sql_stream_store_crypto_keys_memory, Tab}, Id) ->
    sql_stream_store_crypto_keys_memory:delete_original(Tab, Id);
delete_row(Keys, Id) ->
    exec_ok(Keys, delete_original, [{text, Id}]).

reserved_group(<<"$kek:", GroupId/binary>>) when byte_size(GroupId) > 0 ->
    {ok, GroupId};
reserved_group(_) ->
    false.

valid_group(GroupId) ->
    byte_size(GroupId) > 0 andalso binary:match(GroupId, <<"$">>) =:= nomatch.

truthy(true) ->
    true;
truthy(false) ->
    false;
truthy(1) ->
    true;
truthy(0) ->
    false;
truthy(_) ->
    false.
