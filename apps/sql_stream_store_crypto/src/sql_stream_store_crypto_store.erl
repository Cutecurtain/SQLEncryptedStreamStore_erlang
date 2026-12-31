%%%-------------------------------------------------------------------
%% @doc Store behaviour wrapper.
%%
%% The handle is `{store, sql_stream_store_crypto_store, Pid}`. Append
%% encrypts before the inner store. Read, `read_next`, `get_json_data`,
%% and subscriptions return plaintext. Subscriptions are started here,
%% with this handle, because the inner `subscribe_to_*` would deliver
%% ciphertext.
%%
%% A missing key and an envelope is `shredded`, decided here. A missing
%% key and a non-envelope is plaintext. A present key that does not
%% open the envelope is `decrypt_failed`. Read-all and subscription
%% reads redact both and do not fail the page. A failed `link_internal`
%% does not fail the append. There is no DEK cache.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_store).

-behaviour(gen_server).
-behaviour(sql_stream_store).

-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

-export([
    start_link/2,
    disposed_table/0,
    continue_read/3,
    decrypt_json/4,
    ensure_schema/1,
    crypto_shred/2,
    crypto_shred_internal/2,
    bind_stream/3,
    ensure_group/2,
    crypto_shred_group/2,
    migrate_keys/1,
    rotate_keys/1,
    enable_strict/1,
    append_to_stream/4,
    delete_stream/3,
    delete_message/3,
    set_stream_metadata/6,
    read_stream_forwards/5,
    read_stream_backwards/5,
    read_all_forwards/4,
    read_all_backwards/4,
    read_head_position/1,
    read_stream_head_position/2,
    read_stream_head_version/2,
    get_stream_metadata/2,
    list_streams/3,
    list_streams/4,
    subscribe_to_stream/7,
    subscribe_to_all/6,
    dispose/1
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2,
    code_change/3,
    format_status/1
]).

-define(TIMEOUT, 30000).
-define(NOTIFIER_INTERVAL, 1000).
-define(REDACT, <<"{\"shredded\":true}">>).
-define(DISPOSED, sql_stream_store_crypto_disposed).

disposed_table() ->
    ?DISPOSED.

%% Supervisor child. The public handle is built by `sql_stream_store_crypto`.
-spec start_link(sql_stream_store:store(), map()) -> {ok, pid()} | {error, term()}.
start_link({store, Mod, _} = Inner, #{keys := {keys, KeyMod, _}} = Opts)
    when is_atom(Mod), is_atom(KeyMod) ->
    case provider_opt(Opts) of
        {provider, _, _} ->
            gen_server:start_link(?MODULE, Opts#{inner => Inner}, []);
        undefined ->
            {error, key_provider_required}
    end;
start_link(Store, Opts) ->
    {error, {bad_options, Store, Opts}}.

-spec ensure_schema(sql_stream_store:store()) -> ok | {error, term()}.
ensure_schema(Store) ->
    call(Store, ensure_schema).

-spec crypto_shred(sql_stream_store:store(), binary()) -> ok | {error, term()}.
crypto_shred(Store, StreamId) when is_binary(StreamId) ->
    case reserved_id(StreamId) of
        true ->
            {error, {reserved_stream_id, StreamId}};
        false ->
            call(Store, {crypto_shred, StreamId})
    end.

-spec crypto_shred_internal(sql_stream_store:store(), integer()) -> ok | {error, term()}.
crypto_shred_internal(Store, IdInternal) when is_integer(IdInternal) ->
    call(Store, {crypto_shred_internal, IdInternal}).

-spec bind_stream(sql_stream_store:store(), binary(), binary()) -> ok | {error, term()}.
bind_stream(Store, StreamId, GroupId) when is_binary(StreamId), is_binary(GroupId) ->
    call(Store, {bind_stream, StreamId, GroupId}).

-spec ensure_group(sql_stream_store:store(), binary()) -> ok | {error, term()}.
ensure_group(Store, GroupId) when is_binary(GroupId) ->
    call(Store, {ensure_group, GroupId}).

-spec crypto_shred_group(sql_stream_store:store(), binary()) -> ok | {error, term()}.
crypto_shred_group(Store, GroupId) when is_binary(GroupId) ->
    call(Store, {crypto_shred_group, GroupId}).

-spec migrate_keys(sql_stream_store:store()) -> {ok, map()} | {error, term()}.
migrate_keys(Store) ->
    call(Store, migrate_keys).

-spec rotate_keys(sql_stream_store:store()) -> {ok, map()} | {error, term()}.
rotate_keys(Store) ->
    call(Store, rotate_keys).

-spec enable_strict(sql_stream_store:store()) -> ok | {error, term()}.
enable_strict(Store) ->
    call(Store, enable_strict).

-spec append_to_stream(pid(), binary(), integer(), [#new_stream_message{}]) ->
    {ok, #append_result{}} | {error, term()}.
append_to_stream(Pid, StreamId, ExpectedVersion, Messages) ->
    call(Pid, {append_to_stream, StreamId, ExpectedVersion, Messages}).

-spec delete_stream(pid(), binary(), integer()) -> ok | {error, term()}.
delete_stream(Pid, StreamId, ExpectedVersion) ->
    call(Pid, {delete_stream, StreamId, ExpectedVersion}).

-spec delete_message(pid(), binary(), binary()) -> ok | {error, term()}.
delete_message(Pid, StreamId, MessageId) ->
    call(Pid, {delete_message, StreamId, MessageId}).

-spec set_stream_metadata(
    pid(),
    binary(),
    integer(),
    integer() | undefined,
    integer() | undefined,
    binary() | undefined
) -> {ok, #set_stream_metadata_result{}} | {error, term()}.
set_stream_metadata(Pid, StreamId, ExpectedVersion, MaxAge, MaxCount, MetadataJson) ->
    call(Pid, {set_stream_metadata, StreamId, ExpectedVersion, MaxAge, MaxCount, MetadataJson}).

-spec read_stream_forwards(pid(), binary(), integer(), non_neg_integer(), boolean()) ->
    {ok, #read_stream_page{}} | {error, term()}.
read_stream_forwards(Pid, StreamId, FromVersion, MaxCount, Prefetch) ->
    call(Pid, {read_stream, forwards, StreamId, FromVersion, MaxCount, Prefetch}).

-spec read_stream_backwards(pid(), binary(), integer(), non_neg_integer(), boolean()) ->
    {ok, #read_stream_page{}} | {error, term()}.
read_stream_backwards(Pid, StreamId, FromVersion, MaxCount, Prefetch) ->
    call(Pid, {read_stream, backwards, StreamId, FromVersion, MaxCount, Prefetch}).

-spec read_all_forwards(pid(), integer(), non_neg_integer(), boolean()) ->
    {ok, #read_all_page{}} | {error, term()}.
read_all_forwards(Pid, FromPosition, MaxCount, Prefetch) ->
    call(Pid, {read_all, forwards, FromPosition, MaxCount, Prefetch}).

-spec read_all_backwards(pid(), integer(), non_neg_integer(), boolean()) ->
    {ok, #read_all_page{}} | {error, term()}.
read_all_backwards(Pid, FromPosition, MaxCount, Prefetch) ->
    call(Pid, {read_all, backwards, FromPosition, MaxCount, Prefetch}).

-spec read_head_position(pid()) -> {ok, integer()} | {error, term()}.
read_head_position(Pid) ->
    call(Pid, read_head_position).

-spec read_stream_head_position(pid(), binary()) -> {ok, integer()} | {error, term()}.
read_stream_head_position(Pid, StreamId) ->
    call(Pid, {read_stream_head_position, StreamId}).

-spec read_stream_head_version(pid(), binary()) -> {ok, integer()} | {error, term()}.
read_stream_head_version(Pid, StreamId) ->
    call(Pid, {read_stream_head_version, StreamId}).

-spec get_stream_metadata(pid(), binary()) -> {ok, #stream_metadata{}} | {error, term()}.
get_stream_metadata(Pid, StreamId) ->
    call(Pid, {get_stream_metadata, StreamId}).

-spec list_streams(pid(), non_neg_integer(), binary() | undefined) ->
    {ok, #list_streams_page{}} | {error, term()}.
list_streams(Pid, MaxCount, Token) ->
    call(Pid, {list_streams, MaxCount, Token}).

-spec list_streams(pid(), sql_stream_store:pattern(), non_neg_integer(), binary() | undefined) ->
    {ok, #list_streams_page{}} | {error, term()}.
list_streams(Pid, Pattern, MaxCount, Token) ->
    call(Pid, {list_streams, Pattern, MaxCount, Token}).

-spec subscribe_to_stream(
    pid(),
    binary(),
    integer() | undefined,
    fun(),
    fun() | undefined,
    fun() | undefined,
    boolean()
) -> {ok, #stream_subscription{}} | {error, term()}.
subscribe_to_stream(Pid, StreamId, After, Recv, Drop, CaughtUp, Prefetch) ->
    call(Pid, {subscribe, stream, #{
        stream_id => StreamId,
        continue_after => After,
        message_received => Recv,
        dropped => Drop,
        has_caught_up => CaughtUp,
        prefetch => Prefetch
    }}).

-spec subscribe_to_all(
    pid(),
    integer() | undefined,
    fun(),
    fun() | undefined,
    fun() | undefined,
    boolean()
) -> {ok, #all_stream_subscription{}} | {error, term()}.
subscribe_to_all(Pid, After, Recv, Drop, CaughtUp, Prefetch) ->
    call(Pid, {subscribe, all, #{
        continue_after => After,
        message_received => Recv,
        dropped => Drop,
        has_caught_up => CaughtUp,
        prefetch => Prefetch
    }}).

-spec dispose(pid()) -> ok.
dispose(Pid) ->
    sql_stream_store_lifecycle:dispose(?DISPOSED, Pid).

call({store, ?MODULE, Pid}, Request) ->
    call(Pid, Request);
call(Pid, Request) when is_pid(Pid) ->
    sql_stream_store_lifecycle:call(?DISPOSED, Pid, Request, ?TIMEOUT).

init(Opts) ->
    {ok, #{
        inner => maps:get(inner, Opts),
        keys => maps:get(keys, Opts),
        encrypt_metadata => flag(Opts, encrypt_metadata, true),
        on_shredded => maps:get(on_shredded, Opts, error),
        redact_payload => redact_payload(Opts),
        dispose_inner => flag(Opts, dispose_inner, true),
        aad => flag(Opts, aad, true),
        key_provider => provider_opt(Opts),
        group_for => group_fun(Opts),
        binds => #{},
        disposed => false,
        subscriptions => [],
        notifier => undefined,
        notifier_ref => undefined
    }}.

handle_call(Request, _From, #{disposed := true} = State) when Request =/= dispose ->
    {reply, {error, disposed}, State};
handle_call(dispose, _From, State) ->
    ok = sql_stream_store_lifecycle:mark(?DISPOSED, self()),
    drop_subscriptions(State),
    State1 = stop_notifier(State),
    dispose_inner(State1),
    {stop, normal, ok, State1#{disposed => true, subscriptions => []}};
handle_call(Request, From, State) ->
    try dispatch(Request, From, State) of
        {Reply, State1} ->
            {reply, Reply, State1}
    catch
        Class:Reason:Stack ->
            {reply, {error, {Class, Reason, Stack}}, State}
    end.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info({'DOWN', Ref, process, Pid, Reason}, State) ->
    case maps:get(notifier_ref, State) of
        Ref ->
            logger:warning("Polling notifier exited: ~p", [Reason]),
            {noreply, State#{notifier => undefined, notifier_ref => undefined}};
        _ ->
            {noreply, forget_subscription(Pid, State)}
    end;
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, State) ->
    drop_subscriptions(State),
    _ = stop_notifier(State),
    case maps:get(disposed, State) of
        true ->
            ok;
        false ->
            dispose_inner(State)
    end,
    ok.

code_change(_Old, State, _Extra) ->
    {ok, upgrade_state(State)}.

format_status(Status) ->
    maps:map(
        fun
            (state, State) when is_map(State) ->
                State#{
                    key_provider => masked,
                    group_for => masked,
                    binds => masked
                };
            (_Key, Value) ->
                Value
        end,
        Status
    ).

dispatch(ensure_schema, _From, State) ->
    {sql_stream_store_crypto_keys:ensure_schema(maps:get(keys, State)), State};
dispatch({crypto_shred, StreamId}, _From, State) ->
    {shred_stream(State, StreamId), State};
dispatch({crypto_shred_internal, IdInternal}, _From, State) ->
    {sql_stream_store_crypto_keys:delete_internal(maps:get(keys, State), IdInternal), State};
dispatch({bind_stream, StreamId, GroupId}, _From, State) ->
    do_bind(State, StreamId, GroupId);
dispatch({ensure_group, GroupId}, _From, State) ->
    {sql_stream_store_crypto_keys:ensure_group(maps:get(keys, State), GroupId, ctx(State, undefined)), State};
dispatch({crypto_shred_group, GroupId}, _From, State) ->
    {sql_stream_store_crypto_keys:shred_group(maps:get(keys, State), GroupId), State};
dispatch(migrate_keys, _From, State) ->
    Fun = fun(StreamId) -> group_of(State, StreamId) end,
    Reply = sql_stream_store_crypto_keys:migrate_keys(
        maps:get(keys, State),
        ctx(State, undefined),
        Fun
    ),
    State1 = case Reply of
        {ok, _} ->
            State#{binds => #{}};
        _ ->
            State
    end,
    {Reply, State1};
dispatch(enable_strict, _From, State) ->
    {sql_stream_store_crypto_keys:enable_strict(maps:get(keys, State)), State};
dispatch(rotate_keys, _From, State) ->
    {sql_stream_store_crypto_keys:rotate_keys(maps:get(keys, State), ctx(State, undefined)), State};
dispatch({append_to_stream, StreamId, Expected, Messages}, _From, State) ->
    {do_append(State, StreamId, Expected, Messages), State};
dispatch({delete_stream, StreamId, Expected}, _From, State) ->
    {do_delete_stream(State, StreamId, Expected), State};
dispatch({delete_message, StreamId, MessageId}, _From, State) ->
    {sql_stream_store:delete_message(inner(State), StreamId, MessageId), State};
dispatch({set_stream_metadata, StreamId, Expected, MaxAge, MaxCount, Meta}, _From, State) ->
    Reply = sql_stream_store:set_stream_metadata(
        inner(State),
        StreamId,
        Expected,
        MaxAge,
        MaxCount,
        Meta
    ),
    {Reply, State};
dispatch({read_stream, Direction, StreamId, FromVersion, MaxCount, Prefetch}, From, State) ->
    Page = read_stream(Direction, inner(State), StreamId, FromVersion, MaxCount, Prefetch),
    {decrypt_reply(Page, stream_mode(From, State), State), State};
dispatch({read_all, Direction, FromPosition, MaxCount, Prefetch}, _From, State) ->
    Page = read_all(Direction, inner(State), FromPosition, MaxCount, Prefetch),
    {decrypt_reply(Page, all, State), State};
dispatch(read_head_position, _From, State) ->
    {sql_stream_store:read_head_position(inner(State)), State};
dispatch({read_stream_head_position, StreamId}, _From, State) ->
    {sql_stream_store:read_stream_head_position(inner(State), StreamId), State};
dispatch({read_stream_head_version, StreamId}, _From, State) ->
    {sql_stream_store:read_stream_head_version(inner(State), StreamId), State};
dispatch({get_stream_metadata, StreamId}, _From, State) ->
    {sql_stream_store:get_stream_metadata(inner(State), StreamId), State};
dispatch({list_streams, MaxCount, Token}, _From, State) ->
    {sql_stream_store:list_streams(inner(State), MaxCount, Token), State};
dispatch({list_streams, Pattern, MaxCount, Token}, _From, State) ->
    {sql_stream_store:list_streams(inner(State), Pattern, MaxCount, Token), State};
dispatch({subscribe, Kind, Spec}, _From, State) ->
    start_subscription(Kind, Spec, State).

do_append(State, StreamId, Expected, Messages) ->
    case prepare(StreamId, Messages, State) of
        {ok, Prepared, Link} ->
            case sql_stream_store:append_to_stream(inner(State), StreamId, Expected, Prepared) of
                {ok, _Result} = Ok ->
                    maybe_link(State, StreamId, Link),
                    Ok;
                {error, _} = Error ->
                    Error
            end;
        {error, _} = Error ->
            Error
    end.

prepare(StreamId, Messages, State) ->
    case needs_key(StreamId, Messages, State) of
        false ->
            {ok, Messages, false};
        true ->
            case sql_stream_store_crypto_keys:get_or_create(
                maps:get(keys, State),
                StreamId,
                ctx(State, StreamId)
            ) of
                {ok, Dek} ->
                    encrypt_all(Dek, StreamId, Messages, State, []);
                {error, _} = Error ->
                    Error
            end
    end.

encrypt_all(_Dek, _StreamId, [], _State, Acc) ->
    {ok, lists:reverse(Acc), true};
encrypt_all(Dek, StreamId, [Message | Rest], State, Acc) ->
    case encrypt_one(Dek, StreamId, Message, State) of
        {ok, Message1} ->
            encrypt_all(Dek, StreamId, Rest, State, [Message1 | Acc]);
        {error, _} = Error ->
            Error
    end.

encrypt_one(Dek, StreamId, Message, State) ->
    case should_encrypt(StreamId, Message, State) of
        false ->
            {ok, Message};
        true ->
            #new_stream_message{message_id = Id, json_data = Data, json_metadata = Meta} = Message,
            case encrypt_field(Dek, StreamId, Id, <<"json_data">>, Data, true, State) of
                {ok, Data1} ->
                    case encrypt_field(
                        Dek,
                        StreamId,
                        Id,
                        <<"json_metadata">>,
                        Meta,
                        maps:get(encrypt_metadata, State),
                        State
                    ) of
                        {ok, Meta1} ->
                            {ok, Message#new_stream_message{json_data = Data1, json_metadata = Meta1}};
                        {error, _} = Error ->
                            Error
                    end;
                {error, _} = Error ->
                    Error
            end
    end.

encrypt_field(_Dek, _StreamId, _Id, _Field, undefined, _Do, _State) ->
    {ok, undefined};
encrypt_field(_Dek, _StreamId, _Id, _Field, Value, false, _State) ->
    {ok, Value};
encrypt_field(#{key_material := Key}, StreamId, Id, Field, Value, true, State) when is_binary(Value) ->
    sql_stream_store_crypto_encrypt:encrypt(Key, Value, aad(State, StreamId, Id, Field));
encrypt_field(_Dek, _StreamId, _Id, _Field, Value, true, _State) ->
    {ok, Value}.

maybe_link(_State, _StreamId, false) ->
    ok;
maybe_link(State, StreamId, true) ->
    case sql_stream_store_crypto_keys:link_internal(maps:get(keys, State), StreamId) of
        ok ->
            ok;
        {error, Reason} ->
            logger:warning("link_internal failed for ~p: ~p", [StreamId, Reason]),
            ok
    end.

do_delete_stream(State, StreamId, Expected) ->
    case reserved_id(StreamId) of
        true ->
            {error, {reserved_stream_id, StreamId}};
        false ->
            delete_stream_key(State, StreamId, Expected)
    end.

delete_stream_key(State, StreamId, Expected) ->
    case sql_stream_store:delete_stream(inner(State), StreamId, Expected) of
        ok ->
            _ = sql_stream_store_crypto_keys:delete_bind(maps:get(keys, State), StreamId),
            sql_stream_store_crypto_keys:delete_original(maps:get(keys, State), StreamId);
        {error, _} = Error ->
            Error
    end.

read_stream(forwards, Inner, StreamId, FromVersion, MaxCount, Prefetch) ->
    sql_stream_store:read_stream_forwards(Inner, StreamId, FromVersion, MaxCount, Prefetch);
read_stream(backwards, Inner, StreamId, FromVersion, MaxCount, Prefetch) ->
    sql_stream_store:read_stream_backwards(Inner, StreamId, FromVersion, MaxCount, Prefetch).

read_all(forwards, Inner, FromPosition, MaxCount, Prefetch) ->
    sql_stream_store:read_all_forwards(Inner, FromPosition, MaxCount, Prefetch);
read_all(backwards, Inner, FromPosition, MaxCount, Prefetch) ->
    sql_stream_store:read_all_backwards(Inner, FromPosition, MaxCount, Prefetch).

decrypt_reply({ok, Page}, Mode, State) ->
    decrypt_page(Page, frozen(State), Mode);
decrypt_reply({error, _} = Error, _Mode, _State) ->
    Error.

decrypt_page(#read_stream_page{messages = Messages, read_next = Next} = Page, Frozen, Mode) ->
    case decrypt_messages(Messages, Frozen, Mode) of
        {ok, Messages1} ->
            {ok, Page#read_stream_page{messages = Messages1, read_next = wrap_next(Next, Frozen, Mode)}};
        {error, _} = Error ->
            Error
    end;
decrypt_page(#read_all_page{messages = Messages, read_next = Next} = Page, Frozen, Mode) ->
    case decrypt_messages(Messages, Frozen, Mode) of
        {ok, Messages1} ->
            {ok, Page#read_all_page{messages = Messages1, read_next = wrap_next(Next, Frozen, Mode)}};
        {error, _} = Error ->
            Error
    end.

%% `{Module, Function, Args}`. Not a local fun. Resolved when read.
wrap_next(undefined, _Frozen, _Mode) ->
    undefined;
wrap_next({Module, Function, Args}, Frozen, Mode)
    when is_atom(Module), is_atom(Function), is_list(Args) ->
    {?MODULE, continue_read, [{Module, Function, Args}, Frozen, Mode]};
wrap_next(Fun, _Frozen, _Mode) when is_function(Fun) ->
    error({fun_continuation, read_next}).

%% Applies the inner tuple, then decrypts. Called by `read_next/1`.
continue_read({Module, Function, Args}, Frozen, Mode) ->
    case apply(Module, Function, Args) of
        {ok, Page} ->
            decrypt_page(Page, Frozen, Mode);
        Other ->
            Other
    end.

decrypt_messages(Messages, Frozen, Mode) ->
    decrypt_messages(Messages, Frozen, Mode, []).

decrypt_messages([], _Frozen, _Mode, Acc) ->
    {ok, lists:reverse(Acc)};
decrypt_messages([Message | Rest], Frozen, Mode, Acc) ->
    case decrypt_message(Message, Frozen, Mode) of
        {ok, Message1} ->
            decrypt_messages(Rest, Frozen, Mode, [Message1 | Acc]);
        {error, _} = Error ->
            Error
    end.

decrypt_message(#stream_message{stream_id = StreamId, type = Type} = Message, _Frozen, _Mode)
    when StreamId =:= <<"$deleted">>; Type =:= <<"$stream-metadata">>;
         Type =:= <<"$stream-deleted">>; Type =:= <<"$message-deleted">> ->
    {ok, Message};
decrypt_message(#stream_message{stream_id = <<"$$", _/binary>>} = Message, _Frozen, _Mode) ->
    {ok, Message};
decrypt_message(Message, Frozen, Mode) ->
    decrypt_user_message(Message, Frozen, Mode).

decrypt_user_message(Message, Frozen, Mode) ->
    case resolve_data(Message) of
        {ok, Data, Style} ->
            DataResult = decrypt_value(Message, <<"json_data">>, Data, Frozen),
            MetaResult = decrypt_value(
                Message,
                <<"json_metadata">>,
                Message#stream_message.json_metadata,
                Frozen
            ),
            combine(Message, Style, DataResult, MetaResult, Frozen, Mode);
        {error, _} = Error ->
            Error
    end.

resolve_data(#stream_message{json_data = Data}) when is_binary(Data) ->
    {ok, Data, inline};
resolve_data(#stream_message{json_data = undefined, get_json_data = {Module, Function, Args}})
    when is_atom(Module), is_atom(Function), is_list(Args) ->
    case apply(Module, Function, Args) of
        {ok, Data} ->
            {ok, Data, lazy};
        {error, _} = Error ->
            Error;
        Other ->
            {error, {unexpected_json, Other}}
    end;
resolve_data(#stream_message{json_data = undefined, get_json_data = Fun}) when is_function(Fun) ->
    {error, {fun_continuation, get_json_data}};
resolve_data(#stream_message{json_data = Data}) ->
    {ok, Data, inline}.

decrypt_value(_Message, _Field, undefined, _Frozen) ->
    {ok, undefined};
decrypt_value(Message, Field, Data, Frozen) when is_binary(Data) ->
    case sql_stream_store_crypto_encrypt:is_envelope(Data) of
        false ->
            {ok, Data};
        true ->
            open_envelope(Message, Field, Data, Frozen)
    end;
decrypt_value(_Message, _Field, Data, _Frozen) ->
    {ok, Data}.

open_envelope(#stream_message{stream_id = StreamId, message_id = MessageId}, Field, Data, Frozen) ->
    case sql_stream_store_crypto_keys:read_key(
        maps:get(keys, Frozen),
        StreamId,
        ctx(Frozen, StreamId)
    ) of
        shredded ->
            {error, shredded};
        {ok, #{key_material := Key}} ->
            sql_stream_store_crypto_encrypt:decrypt(Key, Data, aad(Frozen, StreamId, MessageId, Field));
        {error, _} = Error ->
            Error
    end.

combine(Message, Style, {ok, Data}, {ok, Meta}, Frozen, Mode) ->
    {ok, finish(Message, Style, Data, Meta, Frozen, Mode)};
combine(Message, _Style, DataResult, MetaResult, Frozen, Mode) ->
    case failure(DataResult, MetaResult) of
        shredded ->
            apply_shredded(Message, Frozen, Mode);
        decrypt_failed ->
            apply_decrypt_failed(Message, Frozen, Mode);
        {error, _} = Error ->
            Error
    end.

failure({error, decrypt_failed}, _) ->
    decrypt_failed;
failure(_, {error, decrypt_failed}) ->
    decrypt_failed;
failure({error, shredded}, _) ->
    shredded;
failure(_, {error, shredded}) ->
    shredded;
failure({error, Reason}, _) ->
    {error, Reason};
failure(_, {error, Reason}) ->
    {error, Reason}.

apply_shredded(Message, Frozen, stream) ->
    case maps:get(on_shredded, Frozen) of
        {redact, Bin} when is_binary(Bin) ->
            {ok, redact(Message, Bin)};
        _ ->
            {error, shredded}
    end;
apply_shredded(Message, Frozen, _Mode) ->
    {ok, redact(Message, maps:get(redact_payload, Frozen))}.

apply_decrypt_failed(_Message, _Frozen, stream) ->
    {error, decrypt_failed};
apply_decrypt_failed(Message, Frozen, _Mode) ->
    {ok, redact(Message, maps:get(redact_payload, Frozen))}.

finish(Message, inline, Data, Meta, _Frozen, _Mode) ->
    Message#stream_message{json_data = Data, json_metadata = Meta, get_json_data = undefined};
finish(Message, lazy, _Data, Meta, Frozen, Mode) ->
    Inner = Message#stream_message.get_json_data,
    Message#stream_message{
        json_data = undefined,
        json_metadata = Meta,
        get_json_data = {?MODULE, decrypt_json, [message_key(Message), Inner, Frozen, Mode]}
    }.

%% Applies the inner tuple, then decrypts. Called by `get_json_data/1`.
%% The DEK is not closed over.
decrypt_json(Message, {Module, Function, Args}, Frozen, Mode) ->
    case apply(Module, Function, Args) of
        {ok, Data} ->
            case decrypt_value(Message, <<"json_data">>, Data, Frozen) of
                {ok, Plain} ->
                    {ok, Plain};
                {error, shredded} ->
                    shredded_json(Frozen, Mode);
                {error, decrypt_failed} = Error ->
                    case Mode of
                        stream ->
                            Error;
                        _ ->
                            {ok, maps:get(redact_payload, Frozen)}
                    end;
                {error, _} = Error ->
                    Error
            end;
        Other ->
            Other
    end.

message_key(#stream_message{stream_id = StreamId, message_id = MessageId}) ->
    #stream_message{stream_id = StreamId, message_id = MessageId}.

shredded_json(Frozen, stream) ->
    case maps:get(on_shredded, Frozen) of
        {redact, Bin} when is_binary(Bin) ->
            {ok, Bin};
        _ ->
            {error, shredded}
    end;
shredded_json(Frozen, _Mode) ->
    {ok, maps:get(redact_payload, Frozen)}.

redact(#stream_message{json_metadata = Meta} = Message, Bin) ->
    Message#stream_message{
        json_data = Bin,
        json_metadata = redact_meta(Meta, Bin),
        get_json_data = undefined
    }.

redact_meta(undefined, _Bin) ->
    undefined;
redact_meta(Meta, Bin) when is_binary(Meta) ->
    case sql_stream_store_crypto_encrypt:is_envelope(Meta) of
        true ->
            Bin;
        false ->
            Meta
    end;
redact_meta(Meta, _Bin) ->
    Meta.

needs_key(StreamId, Messages, State) ->
    lists:any(fun(Message) -> should_encrypt(StreamId, Message, State) end, Messages).

should_encrypt(StreamId, #new_stream_message{type = Type} = Message, State) ->
    not skip(StreamId, Type) andalso has_secret(Message, maps:get(encrypt_metadata, State)).

has_secret(#new_stream_message{json_data = Data}, _EncryptMeta) when is_binary(Data) ->
    true;
has_secret(#new_stream_message{json_metadata = Meta}, true) when is_binary(Meta) ->
    true;
has_secret(_Message, _EncryptMeta) ->
    false.

skip(StreamId, Type) ->
    skip_stream(StreamId) orelse skip_type(Type).

skip_stream(<<"$deleted">>) ->
    true;
skip_stream(<<"$$", _/binary>>) ->
    true;
skip_stream(_StreamId) ->
    false.

skip_type(<<"$stream-metadata">>) ->
    true;
skip_type(<<"$stream-deleted">>) ->
    true;
skip_type(<<"$message-deleted">>) ->
    true;
skip_type(_Type) ->
    false.

aad(#{aad := false}, _StreamId, _MessageId, _Field) ->
    <<>>;
aad(#{aad := true}, StreamId, MessageId, Field) ->
    <<StreamId/binary, 0, MessageId/binary, 0, Field/binary>>.

frozen(State) ->
    maps:with([keys, on_shredded, redact_payload, aad, key_provider, group_for, binds], State).

stream_mode({Pid, _Tag}, State) ->
    case is_worker(Pid, State) of
        true ->
            subscription;
        false ->
            stream
    end.

is_worker(Pid, #{subscriptions := Subs}) ->
    lists:keymember(Pid, 1, Subs).

start_subscription(Kind, Spec, State) ->
    State1 = ensure_notifier(State),
    Tab = ets:new(sql_stream_store_subscription, [set, public]),
    {ok, Sub} = sql_stream_store_subscription:start(Kind, Spec#{
        store => sql_stream_store:store(?MODULE, self()),
        notifier => maps:get(notifier, State1),
        tab => Tab
    }),
    Pid = subscription_pid(Sub),
    Ref = monitor(process, Pid),
    Subs = [{Pid, Ref, Tab, Sub} | maps:get(subscriptions, State1)],
    {{ok, Sub}, State1#{subscriptions => Subs}}.

drop_subscriptions(#{subscriptions := Subs}) ->
    lists:foreach(fun({_Pid, _Ref, _Tab, Sub}) ->
        sql_stream_store_subscription:dispose(Sub)
    end, Subs);
drop_subscriptions(_) ->
    ok.

forget_subscription(Pid, #{subscriptions := Subs} = State) ->
    case lists:keytake(Pid, 1, Subs) of
        {value, {Pid, _Ref, Tab, _Sub}, Rest} ->
            try ets:delete(Tab) of
                _ ->
                    ok
            catch
                error:badarg ->
                    ok
            end,
            State#{subscriptions => Rest};
        false ->
            State
    end.

ensure_notifier(#{notifier := Pid} = State) when is_pid(Pid) ->
    case is_process_alive(Pid) of
        true ->
            State;
        false ->
            start_notifier(State)
    end;
ensure_notifier(State) ->
    start_notifier(State).

start_notifier(State) ->
    Store = sql_stream_store:store(?MODULE, self()),
    Pid = sql_stream_store_notifier:start(Store, ?NOTIFIER_INTERVAL),
    Ref = monitor(process, Pid),
    State#{notifier => Pid, notifier_ref => Ref}.

stop_notifier(#{notifier := Pid, notifier_ref := Ref} = State) when is_pid(Pid) ->
    sql_stream_store_notifier:stop(Pid),
    _ = demonitor(Ref, [flush]),
    State#{notifier => undefined, notifier_ref => undefined};
stop_notifier(State) ->
    State.

dispose_inner(#{dispose_inner := true, inner := Inner}) ->
    sql_stream_store:dispose(Inner);
dispose_inner(_) ->
    ok.

subscription_pid(#stream_subscription{pid = Pid}) ->
    Pid;
subscription_pid(#all_stream_subscription{pid = Pid}) ->
    Pid.

inner(State) ->
    maps:get(inner, State).

flag(Opts, Key, Default) ->
    case maps:get(Key, Opts, Default) of
        true ->
            true;
        false ->
            false;
        _ ->
            Default
    end.

redact_payload(Opts) ->
    case maps:get(redact_payload, Opts, ?REDACT) of
        Bin when is_binary(Bin) ->
            Bin;
        _ ->
            ?REDACT
    end.

provider_opt(Opts) ->
    case maps:get(key_provider, Opts, undefined) of
        {provider, Mod, _} = Provider when is_atom(Mod) ->
            Provider;
        _ ->
            undefined
    end.

group_fun(Opts) ->
    case maps:get(group_for, Opts, undefined) of
        Fun when is_function(Fun, 1) ->
            Fun;
        _ ->
            undefined
    end.

upgrade_state(State) ->
    Provider = case maps:get(key_provider, State, undefined) of
        undefined ->
            env_provider();
        Existing ->
            Existing
    end,
    State#{
        key_provider => shield_provider(Provider),
        group_for => maps:get(group_for, State, undefined),
        binds => #{},
        strict => maps:get(strict, State, false)
    }.

%% A 2.0.0 local provider kept master bytes in the wrapper state.
%% Move those bytes into the provider process when the map is intact.
shield_provider({provider, sql_stream_store_crypto_local_key, Map}) when is_map(Map) ->
    case sql_stream_store_crypto_local_key:start_link(Map) of
        {ok, Provider} ->
            Provider;
        {error, _} ->
            {provider, sql_stream_store_crypto_local_key, Map}
    end;
shield_provider(Provider) ->
    Provider.

env_provider() ->
    case application:get_env(sql_stream_store_crypto, key_provider) of
        {ok, {provider, Mod, _} = Provider} when is_atom(Mod) ->
            Provider;
        _ ->
            undefined
    end.

ctx(State, StreamId) ->
    #{
        provider => maps:get(key_provider, State, undefined),
        group => group_of(State, StreamId)
    }.

group_of(_State, undefined) ->
    undefined;
group_of(State, StreamId) ->
    case maps:get(binds, State, #{}) of
        Map when is_map(Map) ->
            case maps:find(StreamId, Map) of
                {ok, GroupId} ->
                    GroupId;
                error ->
                    persisted_or_fun(State, StreamId)
            end;
        _ ->
            persisted_or_fun(State, StreamId)
    end.

persisted_or_fun(State, StreamId) ->
    case sql_stream_store_crypto_keys:lookup_bind(maps:get(keys, State), StreamId) of
        {ok, GroupId} ->
            GroupId;
        undefined ->
            apply_group_for(State, StreamId)
    end.

apply_group_for(State, StreamId) ->
    case maps:get(group_for, State, undefined) of
        Fun when is_function(Fun, 1) ->
            case Fun(StreamId) of
                GroupId when is_binary(GroupId), byte_size(GroupId) > 0 ->
                    GroupId;
                _ ->
                    undefined
            end;
        _ ->
            undefined
    end.

do_bind(State, StreamId, GroupId) ->
    case {reserved_id(StreamId), reserved_id(GroupId), maps:get(key_provider, State, undefined)} of
        {true, _, _} ->
            {{error, {reserved_stream_id, StreamId}}, State};
        {_, true, _} ->
            {{error, {bad_group, GroupId}}, State};
        {_, _, undefined} ->
            {{error, key_provider_required}, State};
        {_, _, _Provider} ->
            Reply = sql_stream_store_crypto_keys:bind_stream(
                maps:get(keys, State),
                StreamId,
                GroupId,
                ctx(State, StreamId)
            ),
            {Reply, State}
    end.

shred_stream(State, StreamId) ->
    case reserved_id(StreamId) of
        true ->
            {error, {reserved_stream_id, StreamId}};
        false ->
            Keys = maps:get(keys, State),
            _ = sql_stream_store_crypto_keys:delete_bind(Keys, StreamId),
            sql_stream_store_crypto_keys:delete_original(Keys, StreamId)
    end.

reserved_id(<<"$kek:", _/binary>>) ->
    true;
reserved_id(<<"$bind:", _/binary>>) ->
    true;
reserved_id(<<"$strict">>) ->
    true;
reserved_id(_) ->
    false.
