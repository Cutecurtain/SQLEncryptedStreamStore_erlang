%%%-------------------------------------------------------------------
%% @doc MySQL key adapter against the sibling container.
%%
%% The suite calls the wrapper and asserts `{error, shredded}`. The
%% adapter does not. Raw `json_data` is read through the driver, joined
%% on `streams.id_original`, not through the wrapper.
%%
%% `store_opts/1` is not exported by the fixture. This rebuilds the
%% connect fun it passes to the store, from
%% `sql_stream_store_mysql_container:connection_opts/1`.
%% @end
%%%-------------------------------------------------------------------

-module(mysql_keys_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

-export([
    all/0,
    init_per_suite/1,
    end_per_suite/1,
    ensure_schema_twice/1,
    append_stores_envelope_not_plaintext/1,
    read_returns_original/1,
    shred_leaves_ciphertext_and_read_fails/1,
    set_stream_metadata_keeps_maxage/1,
    get_or_create_twice_one_row/1,
    delete_stream_removes_key/1,
    non_ascii_stream_id_round_trips/1
]).

-define(JSON_SQL, <<
    "SELECT m.json_data "
    "FROM messages AS m "
    "INNER JOIN streams AS s ON s.id_internal = m.stream_id_internal "
    "WHERE s.id_original = ?"
>>).
-define(KEY_COUNT_SQL, <<
    "SELECT COUNT(*) FROM stream_encryption_keys WHERE id_original = ?"
>>).

all() ->
    [
        ensure_schema_twice,
        append_stores_envelope_not_plaintext,
        read_returns_original,
        shred_leaves_ciphertext_and_read_fails,
        set_stream_metadata_keeps_maxage,
        get_or_create_twice_one_row,
        delete_stream_removes_key,
        non_ascii_stream_id_round_trips
    ].

%% The fixture links its connection and owns the clock ETS. Common Test
%% exits the init process after it returns, which would take those with
%% it. A process spawned here owns them until end_per_suite.
init_per_suite(Config) ->
    Parent = self(),
    Owner = spawn(fun() -> owner_loop(Parent) end),
    receive
        {Owner, {ok, Extra}} ->
            [{owner, Owner} | Extra] ++ Config;
        {Owner, {error, Reason}} ->
            remove_mysql_container(),
            ct:fail(Reason)
    after 120000 ->
        remove_mysql_container(),
        ct:fail(fixture_timeout)
    end.

end_per_suite(Config) ->
    dispose(?config(store, Config)),
    case ?config(fixture, Config) of
        undefined ->
            ok;
        Fixture ->
            sql_stream_store_mysql_fixture:stop(Fixture)
    end,
    case ?config(owner, Config) of
        undefined ->
            ok;
        Owner when is_pid(Owner) ->
            Owner ! stop,
            ok
    end,
    remove_mysql_container().

remove_mysql_container() ->
    try sql_stream_store_mysql_container:remove_if_used() of
        _ -> ok
    catch
        _:_ -> ok
    end,
    os:cmd("docker rm -f sql-stream-store-tests-mysql >/dev/null 2>&1"),
    ok.

owner_loop(Parent) ->
    Result = try start_fixture() of
        {ok, Extra} ->
            {ok, Extra}
    catch
        Class:Reason:Stack ->
            {error, {Class, Reason, Stack}}
    end,
    Parent ! {self(), Result},
    case Result of
        {ok, _} ->
            receive
                stop ->
                    ok
            end;
        {error, _} ->
            ok
    end.

start_fixture() ->
    %% MySQL 5.6 creates the database as latin1 unless the server
    %% default is utf8mb4. Procedure parameters then reject a
    %% non-ascii stream id. Set the default before the fixture
    %% creates the database. Do not edit the sibling.
    ok = sql_stream_store_mysql_container:ensure_started(),
    ok = utf8mb4_server(),
    {ok, Fixture} = sql_stream_store_mysql_fixture:start(),
    try
        Database = maps:get(database, Fixture),
        Connect = connect_fun(Database),
        {ok, Keys} = sql_stream_store_crypto_mysql:start_link(#{connect => Connect}),
        {ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
            kid => <<"test">>,
            key => crypto:strong_rand_bytes(32)
        }),
        {ok, Store} = sql_stream_store_crypto:start_link(
            maps:get(store, Fixture),
            #{keys => Keys, key_provider => Provider}
        ),
        {ok, [{fixture, Fixture}, {keys, Keys}, {store, Store}, {connect, Connect}, {provider, Provider}]}
    catch
        Class:Reason:Stack ->
            _ = sql_stream_store_mysql_fixture:stop(Fixture),
            remove_mysql_container(),
            erlang:raise(Class, Reason, Stack)
    end.

ensure_schema_twice(Config) ->
    ok = sql_stream_store_crypto:ensure_schema(?config(store, Config)),
    ok = sql_stream_store_crypto:ensure_schema(?config(store, Config)).

append_stores_envelope_not_plaintext(Config) ->
    ok = ensure(Config),
    StreamId = <<"append-envelope">>,
    Plain = marker(<<"append-envelope">>),
    append(Config, StreamId, <<"00000000-0000-0000-0000-000000000001">>, Plain),
    [Raw] = raw_json(Config, StreamId),
    nomatch = binary:match(Raw, Plain),
    Map = json:decode(Raw),
    1 = maps:get(<<"v">>, Map),
    <<"AES-256-GCM">> = maps:get(<<"alg">>, Map).

read_returns_original(Config) ->
    ok = ensure(Config),
    StreamId = <<"read-original">>,
    Plain = marker(<<"read-original">>),
    append(Config, StreamId, <<"00000000-0000-0000-0000-000000000002">>, Plain),
    [Message] = read(Config, StreamId),
    Plain = Message#stream_message.json_data.

shred_leaves_ciphertext_and_read_fails(Config) ->
    ok = ensure(Config),
    StreamId = <<"shred-keeps-row">>,
    Plain = marker(<<"shred-keeps-row">>),
    append(Config, StreamId, <<"00000000-0000-0000-0000-000000000003">>, Plain),
    [Raw] = raw_json(Config, StreamId),
    nomatch = binary:match(Raw, Plain),
    ok = sql_stream_store_crypto:crypto_shred(?config(store, Config), StreamId),
    [Still] = raw_json(Config, StreamId),
    Still = Raw,
    {error, shredded} = sql_stream_store:read_stream_forwards(
        ?config(store, Config),
        StreamId,
        0,
        10,
        true
    ).

set_stream_metadata_keeps_maxage(Config) ->
    ok = ensure(Config),
    StreamId = <<"meta-maxage">>,
    {ok, #set_stream_metadata_result{}} = sql_stream_store:set_stream_metadata(
        ?config(store, Config),
        StreamId,
        ?EXPECTED_VERSION_ANY,
        60,
        10,
        <<"{\"a\":1}">>
    ),
    [Body] = raw_json(Config, <<"$$", StreamId/binary>>),
    {_, _} = binary:match(Body, <<"\"MaxAge\":">>).

get_or_create_twice_one_row(Config) ->
    ok = ensure(Config),
    StreamId = <<"one-key">>,
    Ctx = #{provider => ?config(provider, Config)},
    {ok, First} = sql_stream_store_crypto_keys:get_or_create(?config(keys, Config), StreamId, Ctx),
    {ok, Second} = sql_stream_store_crypto_keys:get_or_create(?config(keys, Config), StreamId, Ctx),
    Key = maps:get(key_material, First),
    Key = maps:get(key_material, Second),
    <<"AES-256-GCM">> = maps:get(algorithm, First),
    false = maps:get(wrapped, First),
    true = is_binary(Key),
    32 = byte_size(Key),
    1 = key_count(Config, StreamId).

delete_stream_removes_key(Config) ->
    ok = ensure(Config),
    StreamId = <<"delete-removes-key">>,
    append(Config, StreamId, <<"00000000-0000-0000-0000-000000000004">>, marker(<<"delete-key">>)),
    1 = key_count(Config, StreamId),
    ok = sql_stream_store:delete_stream(?config(store, Config), StreamId, ?EXPECTED_VERSION_ANY),
    0 = key_count(Config, StreamId).

non_ascii_stream_id_round_trips(Config) ->
    ok = ensure(Config),
    StreamId = <<"s-αβγ-ключ"/utf8>>,
    Plain = marker(<<"non-ascii">>),
    append(Config, StreamId, <<"00000000-0000-0000-0000-000000000005">>, Plain),
    [Message] = read(Config, StreamId),
    StreamId = Message#stream_message.stream_id,
    Plain = Message#stream_message.json_data,
    ok = sql_stream_store_crypto:crypto_shred(?config(store, Config), StreamId),
    {error, shredded} = sql_stream_store:read_stream_forwards(
        ?config(store, Config),
        StreamId,
        0,
        10,
        true
    ).

ensure(Config) ->
    sql_stream_store_crypto:ensure_schema(?config(store, Config)).

utf8mb4_server() ->
    {ok, Conn} = mysql:start_link(sql_stream_store_mysql_container:connection_opts(undefined)),
    try
        ok = mysql:query(Conn, <<"SET GLOBAL character_set_server = utf8mb4">>),
        ok = mysql:query(Conn, <<"SET GLOBAL collation_server = utf8mb4_unicode_ci">>)
    after
        stop_conn(Conn)
    end.

%% Same options the fixture closes over. `store_opts/1` is private there.
connect_fun(Database) ->
    Opts = lists:keystore(
        query_timeout,
        1,
        sql_stream_store_mysql_container:connection_opts(Database),
        {query_timeout, 120000}
    ),
    fun() -> mysql:start_link(Opts) end.

append(Config, StreamId, MessageId, Plain) ->
    {ok, #append_result{}} = sql_stream_store:append_to_stream(
        ?config(store, Config),
        StreamId,
        ?EXPECTED_VERSION_ANY,
        [#new_stream_message{
            message_id = MessageId,
            type = <<"T">>,
            json_data = Plain,
            json_metadata = undefined
        }]
    ),
    ok.

read(Config, StreamId) ->
    {ok, #read_stream_page{status = success, messages = Messages}} =
        sql_stream_store:read_stream_forwards(?config(store, Config), StreamId, 0, 10, true),
    Messages.

raw_json(Config, StreamId) ->
    {ok, _Columns, Rows} = raw(Config, ?JSON_SQL, [StreamId]),
    [to_bin(Cell) || [Cell] <- Rows].

key_count(Config, StreamId) ->
    {ok, _Columns, [[Cell]]} = raw(Config, ?KEY_COUNT_SQL, [StreamId]),
    count_cell(Cell).

raw(Config, Sql, Params) ->
    Connect = ?config(connect, Config),
    {ok, Conn} = Connect(),
    try
        ok = mysql:query(Conn, <<"SET NAMES utf8mb4">>),
        mysql:query(Conn, Sql, Params)
    after
        stop_conn(Conn)
    end.

stop_conn(Conn) ->
    try mysql:stop(Conn) of
        ok ->
            ok
    catch
        _:_ ->
            ok
    end.

dispose(undefined) ->
    ok;
dispose(Store) ->
    try sql_stream_store:dispose(Store) of
        ok ->
            ok
    catch
        _:_ ->
            ok
    end.

marker(Name) ->
    <<"{\"marker\":\"PLAINTEXT-MARKER-", Name/binary, "\"}">>.

to_bin(Bin) when is_binary(Bin) ->
    Bin;
to_bin(List) when is_list(List) ->
    iolist_to_binary(List).

count_cell(N) when is_integer(N) ->
    N;
count_cell(Bin) when is_binary(Bin) ->
    binary_to_integer(Bin);
count_cell(List) when is_list(List) ->
    binary_to_integer(iolist_to_binary(List)).
