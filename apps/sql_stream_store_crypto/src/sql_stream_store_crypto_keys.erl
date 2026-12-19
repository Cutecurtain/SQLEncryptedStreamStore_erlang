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
%% `delete_original`, `delete_internal`. `select_key` columns, in
%% order: `key_material`, `algorithm`, `wrapped`. A schema name is
%% substituted for `__schema__` only when it matches
%% `^[A-Za-z_][A-Za-z0-9_]*$`.
%%
%% Bind order:
%%
%% * `insert_key` — `{text, Id}, {bytes, Key}, {text, <<"AES-256-GCM">>}`
%% * `select_key`, `link_internal`, `delete_original` — `{text, Id}`
%% * `delete_internal` — `{int, IdInternal}`
%%
%% A successful key is `#{key_material, algorithm, wrapped}`. There is
%% no DEK cache.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_keys).

-export([
    ensure_schema/1,
    get_or_create/2,
    read_key/2,
    link_internal/2,
    delete_original/2,
    delete_internal/2,
    split_script/1,
    apply_schema/2
]).

-export_type([keys/0, param/0, rows/0, cell/0, dek/0]).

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

-define(ALG, <<"AES-256-GCM">>).
-define(SCHEMA_RE, <<"^[A-Za-z_][A-Za-z0-9_]*$">>).
%% In the persistent_term key. A later patch that changes
%% priv/stream_encryption_keys.sql or this parser bumps this literal
%% so the old term misses. Do not clear the term from code_change.
-define(SQL_CACHE_GENERATION, 1).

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
get_or_create({keys, sql_stream_store_crypto_keys_memory, Tab} = Keys, Id)
    when is_binary(Id) ->
    Key = crypto:strong_rand_bytes(32),
    case sql_stream_store_crypto_keys_memory:insert_new(Tab, Id, Key) of
        ok ->
            accept(Key, ?ALG, false);
        duplicate ->
            existing_after_race(Keys, Id)
    end;
get_or_create({keys, _Mod, _State} = Keys, Id) when is_binary(Id) ->
    Key = crypto:strong_rand_bytes(32),
    Params = [{text, Id}, {bytes, Key}, {text, ?ALG}],
    case exec_op(Keys, insert_key, Params) of
        {ok, [[RowKey, Alg, Wrapped]]} ->
            accept(RowKey, Alg, Wrapped);
        {ok, []} ->
            existing_after_race(Keys, Id);
        {ok, N} when is_integer(N), N >= 0 ->
            existing_after_race(Keys, Id);
        duplicate ->
            existing_after_race(Keys, Id);
        {error, _} = Error ->
            Error;
        Other ->
            {error, {unexpected_exec, Other}}
    end.

-spec read_key(keys(), binary()) -> {ok, dek()} | shredded | {error, term()}.
read_key(Keys, Id) when is_binary(Id) ->
    case select_rows(Keys, Id) of
        {ok, []} ->
            shredded;
        {ok, [[RowKey, Alg, Wrapped]]} ->
            accept(RowKey, Alg, Wrapped);
        {ok, Other} ->
            {error, {bad_key_row, Other}};
        {error, _} = Error ->
            Error
    end.

-spec link_internal(keys(), binary()) -> ok | {error, term()}.
link_internal({keys, sql_stream_store_crypto_keys_memory, Tab}, Id) when is_binary(Id) ->
    sql_stream_store_crypto_keys_memory:link_internal(Tab, Id);
link_internal(Keys, Id) when is_binary(Id) ->
    exec_ok(Keys, link_internal, [{text, Id}]).

-spec delete_original(keys(), binary()) -> ok | {error, term()}.
delete_original({keys, sql_stream_store_crypto_keys_memory, Tab}, Id) when is_binary(Id) ->
    sql_stream_store_crypto_keys_memory:delete_original(Tab, Id);
delete_original(Keys, Id) when is_binary(Id) ->
    exec_ok(Keys, delete_original, [{text, Id}]).

-spec delete_internal(keys(), integer()) -> ok | {error, term()}.
delete_internal({keys, sql_stream_store_crypto_keys_memory, Tab}, Id) when is_integer(Id) ->
    sql_stream_store_crypto_keys_memory:delete_internal(Tab, Id);
delete_internal(Keys, Id) when is_integer(Id) ->
    exec_ok(Keys, delete_internal, [{int, Id}]).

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

existing_after_race(Keys, Id) ->
    case read_key(Keys, Id) of
        shredded ->
            {error, {missing_after_duplicate, Id}};
        Other ->
            Other
    end.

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
    Required = [ensure, insert_key, select_key, link_internal, delete_original, delete_internal],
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

accept(Key, ?ALG, false) when is_binary(Key), byte_size(Key) =:= 32 ->
    {ok, #{key_material => Key, algorithm => ?ALG, wrapped => false}};
accept(Key, ?ALG, true) when is_binary(Key) ->
    {error, unsupported_algorithm};
accept(_Key, Alg, Wrapped) when Alg =/= ?ALG; Wrapped =:= true ->
    {error, unsupported_algorithm};
accept(Key, Alg, Wrapped) ->
    {error, {bad_key_row, Key, Alg, Wrapped}}.
