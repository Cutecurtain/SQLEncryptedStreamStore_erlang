%%%-------------------------------------------------------------------
%% @doc HAL and HTTP crypto suite. In-memory store and memory keys.
%% No Docker, no SQL, no key table.
%%
%% Remote calls only for `sql_stream_store_hal`,
%% `sql_stream_store_http_store`, and
%% `sql_stream_store_in_memory_store`, so this file compiles against
%% `sql_stream_store_common`. Do not `-include` those apps' headers.
%%
%% The sibling prefix stripper
%% (`sql_stream_store_http_stripper`) lives in
%% `SQLStreamStore_erlang/apps/sql_stream_store_http/ct`. It is not an
%% application module, and this suite does not copy it. The HTTP
%% client talks to HAL on port 0 at `http://127.0.0.1:{port}/`.
%%
%% Server-side: HAL is on the wrapper. Client-side: HAL is on the
%% plain store, and the wrapper is around the HTTP client. Do not
%% wrap both. Do not point the key adapter at a HAL URL.
%%
%% Stop the listener before disposing the wrapper. `stop/1` does not
%% dispose the store. The wrapper does not stop the key adapter.
%% `dispose_inner` is false so this suite owns the inner store and
%% the HTTP client.
%% @end
%%%-------------------------------------------------------------------

-module(hal_http_crypto_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

-export([
    all/0,
    init_per_testcase/2,
    end_per_testcase/2,
    server_side_http_client_reads_plaintext/1,
    server_side_unwrapped_store_is_envelope/1,
    server_side_shred_fails_http_read/1,
    server_side_metadata_round_trip/1,
    client_side_unwrapped_store_is_envelope/1,
    client_side_shred_hides_event_from_new_wrapper/1
]).

all() ->
    [
        server_side_http_client_reads_plaintext,
        server_side_unwrapped_store_is_envelope,
        server_side_shred_fails_http_read,
        server_side_metadata_round_trip,
        client_side_unwrapped_store_is_envelope,
        client_side_shred_hides_event_from_new_wrapper
    ].

init_per_testcase(Name, Config) ->
    World = case Name of
        server_side_http_client_reads_plaintext ->
            start_server();
        server_side_unwrapped_store_is_envelope ->
            start_server();
        server_side_shred_fails_http_read ->
            start_server();
        server_side_metadata_round_trip ->
            start_server();
        client_side_unwrapped_store_is_envelope ->
            start_client();
        client_side_shred_hides_event_from_new_wrapper ->
            start_client()
    end,
    [{world, World} | Config].

%% Client, listener, wrapper, inner store, keys. The listener is
%% stopped before the wrapper is disposed.
end_per_testcase(_Name, Config) ->
    stop_world(?config(world, Config)),
    ok.

%% HAL is on the wrapper. The HTTP client reads plaintext. The wire
%% is plaintext. TLS is separate.
server_side_http_client_reads_plaintext(Config) ->
    #{client := Client} = world(Config),
    Plain = plain(<<"server-read">>),
    ok = append(Client, <<"server-plain">>, Plain),
    Message = read_one(Client, <<"server-plain">>),
    <<"T">> = Message#stream_message.type,
    assert_plaintext(Message#stream_message.json_data, <<"server-read">>).

%% The messages table holds the envelope. A read on the unwrapped
%% in-memory store is not plaintext.
server_side_unwrapped_store_is_envelope(Config) ->
    #{client := Client, inner := Inner} = world(Config),
    ok = append(Client, <<"server-envelope">>, plain(<<"server-envelope">>)),
    Message = read_one(Inner, <<"server-envelope">>),
    <<"T">> = Message#stream_message.type,
    assert_envelope(Message#stream_message.json_data, <<"server-envelope">>).

%% Shred is `crypto_shred/2` on the wrapper. There is no HAL route.
%% `{error, shredded}` at the wrapper is an unknown error to HAL.
%% `sql_stream_store_hal_read` has no exported `error/1`. The stream
%% read calls `error(Reason)`, which raises, and the handler already
%% maps that.
%%
%% Observed HTTP status for `{error, shredded}`: 500. The client
%% returned `{error, {http_status, 500, <<"shredded">>}}`. Assert
%% only that status.
server_side_shred_fails_http_read(Config) ->
    #{client := Client, wrapper := Wrapper} = world(Config),
    StreamId = <<"server-shred">>,
    ok = append(Client, StreamId, plain(<<"server-shred">>)),
    ok = sql_stream_store_crypto:crypto_shred(Wrapper, StreamId),
    {error, shredded} =
        sql_stream_store:read_stream_forwards(Wrapper, StreamId, 0, 10, true),
    {error, {http_status, 500, _Type}} =
        sql_stream_store:read_stream_forwards(Client, StreamId, 0, 10, true).

%% The wrapper delegates `set_stream_metadata` raw. The metadata
%% stream id is `<<"$$", StreamId/binary>>`. The stored body is not
%% an envelope, and `"MaxAge":` remains. The HTTP client still
%% round-trips the max age.
server_side_metadata_round_trip(Config) ->
    #{client := Client, inner := Inner} = world(Config),
    StreamId = <<"server-meta">>,
    {ok, #set_stream_metadata_result{}} = sql_stream_store:set_stream_metadata(
        Client,
        StreamId,
        ?EXPECTED_VERSION_ANY,
        60,
        undefined,
        undefined
    ),
    {ok, #stream_metadata{stream_id = StreamId, max_age = 60}} =
        sql_stream_store:get_stream_metadata(Client, StreamId),
    MetaId = <<"$$", StreamId/binary>>,
    Message = read_one(Inner, MetaId),
    false = sql_stream_store_crypto_encrypt:is_envelope(Message#stream_message.json_data),
    {_, _} = binary:match(Message#stream_message.json_data, <<"\"MaxAge\":">>).

%% Plain store behind HAL. Wrapper around the HTTP client. The
%% unwrapped store read is an envelope, so the server does not hold
%% the DEK.
client_side_unwrapped_store_is_envelope(Config) ->
    #{wrapper := Wrapper, inner := Inner} = world(Config),
    ok = append(Wrapper, <<"client-envelope">>, plain(<<"client-envelope">>)),
    Message = read_one(Inner, <<"client-envelope">>),
    <<"T">> = Message#stream_message.type,
    assert_envelope(Message#stream_message.json_data, <<"client-envelope">>).

%% Shred deletes the key in this client's memory adapter. A new
%% wrapper with an empty memory adapter cannot read the event. That
%% is the adapter dying with the keys, not a server shred. The plain
%% store still holds the envelope. Two DEKs, and this server has
%% neither.
client_side_shred_hides_event_from_new_wrapper(Config) ->
    #{client := Client, wrapper := Wrapper, inner := Inner} = world(Config),
    StreamId = <<"client-shred">>,
    ok = append(Wrapper, StreamId, plain(<<"client-shred">>)),
    Before = read_one(Inner, StreamId),
    assert_envelope(Before#stream_message.json_data, <<"client-shred">>),
    ok = sql_stream_store_crypto:crypto_shred(Wrapper, StreamId),
    {ok, Keys2} = sql_stream_store_crypto_keys_memory:start_link(),
    try
        Wrapper2 = wrap(Client, Keys2),
        try
            {error, shredded} = sql_stream_store:read_stream_forwards(
                Wrapper2,
                StreamId,
                0,
                10,
                true
            ),
            After = read_one(Inner, StreamId),
            assert_envelope(After#stream_message.json_data, <<"client-shred">>)
        after
            dispose(Wrapper2)
        end
    after
        delete_keys(Keys2)
    end.

start_server() ->
    Inner = start_inner(),
    {ok, Keys} = sql_stream_store_crypto_keys_memory:start_link(),
    Wrapper = wrap(Inner, Keys),
    Listener = start_listener(Wrapper),
    Client = start_client(Listener),
    #{
        inner => Inner,
        keys => Keys,
        wrapper => Wrapper,
        listener => Listener,
        client => Client
    }.

%% HAL on the plain store. Do not wrap that store.
start_client() ->
    Inner = start_inner(),
    Listener = start_listener(Inner),
    Client = start_client(Listener),
    {ok, Keys} = sql_stream_store_crypto_keys_memory:start_link(),
    Wrapper = wrap(Client, Keys),
    #{
        inner => Inner,
        keys => Keys,
        wrapper => Wrapper,
        listener => Listener,
        client => Client
    }.

start_inner() ->
    {ok, Pid} = sql_stream_store_in_memory_store:start(#{get_utc_now => clock()}),
    sql_stream_store:store(sql_stream_store_in_memory_store, Pid).

start_listener(Store) ->
    {ok, Listener} = sql_stream_store_hal:start_link(Store, #{}),
    Listener.

start_client(Listener) ->
    Port = sql_stream_store_hal:port(Listener),
    {ok, Pid} = sql_stream_store_http_store:start_link(#{
        base_address => base_address(Port),
        get_utc_now => clock(),
        log_name => <<"hal_http_crypto">>
    }),
    sql_stream_store:store(sql_stream_store_http_store, Pid).

wrap(Inner, Keys) ->
    {ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
        kid => <<"test">>,
        key => crypto:strong_rand_bytes(32)
    }),
    {ok, Store} = sql_stream_store_crypto:start_link(Inner, #{
        keys => Keys,
        key_provider => Provider,
        dispose_inner => false
    }),
    ok = sql_stream_store_crypto:ensure_schema(Store),
    Store.

stop_world(#{
    client := Client,
    listener := Listener,
    wrapper := Wrapper,
    inner := Inner,
    keys := Keys
}) ->
    dispose(Client),
    stop_listener(Listener),
    dispose(Wrapper),
    dispose(Inner),
    delete_keys(Keys),
    ok.

base_address(Port) when is_integer(Port) ->
    iolist_to_binary([
        <<"http://127.0.0.1:">>,
        integer_to_binary(Port),
        <<"/">>
    ]).

clock() ->
    fun() -> erlang:system_time(microsecond) end.

append(Store, StreamId, Data) ->
    {ok, #append_result{}} = sql_stream_store:append_to_stream(
        Store,
        StreamId,
        ?EXPECTED_VERSION_ANY,
        [message(<<"T">>, Data)]
    ),
    ok.

read_one(Store, StreamId) ->
    {ok, #read_stream_page{status = success, messages = [Message]}} =
        sql_stream_store:read_stream_forwards(Store, StreamId, 0, 10, true),
    Message.

message(Type, Data) ->
    #new_stream_message{
        message_id = uuid(),
        type = Type,
        json_data = Data,
        json_metadata = undefined
    }.

plain(Name) ->
    <<"{\"data\":\"", (marker(Name))/binary, "\"}">>.

marker(Name) ->
    <<"PLAINTEXT-MARKER-", Name/binary>>.

assert_plaintext(Data, Name) ->
    false = sql_stream_store_crypto_encrypt:is_envelope(Data),
    {_, _} = binary:match(Data, marker(Name)).

assert_envelope(Data, Name) ->
    true = sql_stream_store_crypto_encrypt:is_envelope(Data),
    nomatch = binary:match(Data, marker(Name)),
    Map = json:decode(Data),
    1 = maps:get(<<"v">>, Map),
    <<"AES-256-GCM">> = maps:get(<<"alg">>, Map).

%% Dashed UUID. HAL rejects a message id that is not a guid.
uuid() ->
    <<A:32, B:16, C:16, D:16, E:48>> = crypto:strong_rand_bytes(16),
    C4 = (C band 16#0fff) bor 16#4000,
    D2 = (D band 16#3fff) bor 16#8000,
    iolist_to_binary(io_lib:format(
        "~8.16.0b-~4.16.0b-~4.16.0b-~4.16.0b-~12.16.0b",
        [A, B, C4, D2, E]
    )).

dispose(undefined) ->
    ok;
dispose(Store) ->
    try sql_stream_store:dispose(Store) of
        ok ->
            ok
    catch
        Class:Reason ->
            ct:pal("dispose failed ~p:~p", [Class, Reason]),
            ok
    end.

stop_listener(undefined) ->
    ok;
stop_listener(Pid) when is_pid(Pid) ->
    try sql_stream_store_hal:stop(Pid) of
        _ ->
            ok
    catch
        Class:Reason ->
            ct:pal("hal stop failed ~p:~p", [Class, Reason]),
            ok
    end.

delete_keys(undefined) ->
    ok;
delete_keys({keys, sql_stream_store_crypto_keys_memory, Tab}) ->
    try ets:delete(Tab) of
        _ ->
            ok
    catch
        error:badarg ->
            ok
    end.

world(Config) ->
    ?config(world, Config).
