%%%-------------------------------------------------------------------
%% @doc SQL Server adapter against the sibling container.
%%
%% The adapter does not return `shredded`. This suite calls the wrapper
%% and asserts `{error, shredded}`.
%% @end
%%%-------------------------------------------------------------------

-module(mssql_keys_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

-compile({nowarn_deprecated_function, [
    {odbc, sql_query, 3},
    {odbc, param_query, 4}
]}).

-export([
    suite/0,
    all/0,
    init_per_suite/1,
    end_per_suite/1,
    init_per_testcase/2,
    end_per_testcase/2,
    ensure_schema_twice/1,
    append_stores_envelope_not_plaintext/1,
    read_returns_original/1,
    shred_leaves_ciphertext_and_read_fails/1,
    set_stream_metadata_keeps_maxage/1,
    get_or_create_twice_one_row/1,
    delete_stream_removes_key/1,
    link_internal_ambiguous_stream/1
]).

-define(PLAIN, <<"{\"data\":\"PLAINTEXT-MARKER-mssql\"}">>).
-define(MARKER, <<"PLAINTEXT-MARKER-mssql">>).

suite() ->
    [{timetrap, {minutes, 10}}].

all() ->
    [
        ensure_schema_twice,
        append_stores_envelope_not_plaintext,
        read_returns_original,
        shred_leaves_ciphertext_and_read_fails,
        set_stream_metadata_keeps_maxage,
        get_or_create_twice_one_row,
        delete_stream_removes_key,
        link_internal_ambiguous_stream
    ].

%% Common Test calls `init_per_suite/1` when `end_per_suite/1` is
%% exported. A missing one is `undef`, and every case is skipped.
%% That callback runs in another process. A linked store dies with it,
%% so the store starts in `init_per_testcase`.
init_per_suite(Config) ->
    Config.

init_per_testcase(_Name, Config) ->
    ct:timetrap({minutes, 10}),
    {ok, Fixture} = sql_stream_store_mssql_fixture:start(),
    try
        start_wrapper(Fixture, Config)
    catch
        Class:Reason:Stack ->
            stop_fixture(Fixture),
            remove_mssql_container(),
            erlang:raise(Class, Reason, Stack)
    end.

end_per_suite(_Config) ->
    remove_mssql_container().

end_per_testcase(_Name, Config) ->
    case ?config(store, Config) of
        undefined ->
            ok;
        Store ->
            sql_stream_store:dispose(Store)
    end,
    stop_fixture(?config(fixture, Config)),
    ok.

stop_fixture(undefined) ->
    ok;
stop_fixture(Fixture) ->
    try sql_stream_store_mssql_fixture:stop(Fixture) of
        _ -> ok
    catch
        _:_ -> ok
    end.

remove_mssql_container() ->
    try sql_stream_store_mssql_container:remove_if_used() of
        _ -> ok
    catch
        _:_ -> ok
    end,
    os:cmd("docker rm -f sql-stream-store-tests-mssql >/dev/null 2>&1"),
    ok.

ensure_schema_twice(Config) ->
    Store = ?config(store, Config),
    ok = sql_stream_store_crypto:ensure_schema(Store),
    ok = sql_stream_store_crypto:ensure_schema(Store),
    1 = with_conn(Config, fun(Conn) ->
        selected_int(odbc:sql_query(
            Conn,
            "SELECT COUNT(*) FROM sys.indexes "
            "WHERE name = N'UQ_StreamEncryptionKeys_StreamIdInternal' "
            "AND object_id = OBJECT_ID(N'dbo.StreamEncryptionKeys', N'U')",
            timeout()
        ))
    end).

append_stores_envelope_not_plaintext(Config) ->
    StreamId = <<"append-envelope">>,
    append(Config, StreamId, <<"00000000-0000-0000-0000-000000000001">>),
    Json = raw_json(Config, StreamId),
    ct:pal("json_data=~p", [Json]),
    nomatch = binary:match(Json, ?MARKER),
    Map = json:decode(Json),
    <<"AES-256-GCM">> = maps:get(<<"alg">>, Map),
    1 = maps:get(<<"v">>, Map).

read_returns_original(Config) ->
    StreamId = <<"read-original">>,
    append(Config, StreamId, <<"00000000-0000-0000-0000-000000000002">>),
    {ok, #read_stream_page{messages = [Message]}} =
        sql_stream_store:read_stream_forwards(?config(store, Config), StreamId, 0, 10, true),
    ?PLAIN = Message#stream_message.json_data.

shred_leaves_ciphertext_and_read_fails(Config) ->
    StreamId = <<"shred-ciphertext">>,
    append(Config, StreamId, <<"00000000-0000-0000-0000-000000000003">>),
    ok = sql_stream_store_crypto:crypto_shred(?config(store, Config), StreamId),
    1 = message_count(Config, StreamId),
    Json = raw_json(Config, StreamId),
    nomatch = binary:match(Json, ?MARKER),
    {error, shredded} =
        sql_stream_store:read_stream_forwards(?config(store, Config), StreamId, 0, 10, true).

set_stream_metadata_keeps_maxage(Config) ->
    StreamId = <<"meta-maxage">>,
    {ok, #set_stream_metadata_result{}} =
        sql_stream_store:set_stream_metadata(
            ?config(store, Config),
            StreamId,
            ?EXPECTED_VERSION_ANY,
            60,
            undefined,
            undefined
        ),
    Body = raw_json(Config, <<"$$", StreamId/binary>>),
    ct:pal("metadata=~p", [Body]),
    true = binary:match(Body, <<"\"MaxAge\":">>) =/= nomatch.

get_or_create_twice_one_row(Config) ->
    Keys = ?config(keys, Config),
    Id = <<"get-or-create">>,
    Ctx = #{provider => ?config(provider, Config)},
    {ok, #{key_material := Key, algorithm := <<"AES-256-GCM">>, wrapped := false}} =
        sql_stream_store_crypto_keys:get_or_create(Keys, Id, Ctx),
    true = is_binary(Key) andalso byte_size(Key) =:= 32,
    {ok, #{key_material := Key, algorithm := <<"AES-256-GCM">>, wrapped := false}} =
        sql_stream_store_crypto_keys:get_or_create(Keys, Id, Ctx),
    1 = key_count(Config, Id).

delete_stream_removes_key(Config) ->
    StreamId = <<"delete-key">>,
    append(Config, StreamId, <<"00000000-0000-0000-0000-000000000004">>),
    {ok, #{}} = sql_stream_store_crypto_keys:read_key(
        ?config(keys, Config), StreamId, #{provider => ?config(provider, Config)}
    ),
    ok = sql_stream_store:delete_stream(?config(store, Config), StreamId, ?EXPECTED_VERSION_ANY),
    shredded = sql_stream_store_crypto_keys:read_key(?config(keys, Config), StreamId),
    0 = key_count(Config, StreamId).

link_internal_ambiguous_stream(Config) ->
    Id = <<"ambiguous-stream">>,
    {ok, #{}} = sql_stream_store_crypto_keys:get_or_create(
        ?config(keys, Config), Id, #{provider => ?config(provider, Config)}
    ),
    ok = with_conn(Config, fun(Conn) ->
        insert_stream(Conn, lists:duplicate(42, $a), Id),
        insert_stream(Conn, lists:duplicate(42, $b), Id)
    end),
    {error, {ambiguous_stream, Id}} =
        sql_stream_store_crypto_keys:link_internal(?config(keys, Config), Id).

start_wrapper(Fixture, Config) ->
    Database = maps:get(database, Fixture),
    Connect = fun() -> sql_stream_store_mssql_container:connect(Database) end,
    {ok, Keys} = sql_stream_store_crypto_mssql:start_link(#{connect => Connect}),
    {ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
        kid => <<"test">>,
        key => crypto:strong_rand_bytes(32)
    }),
    {ok, Store} = sql_stream_store_crypto:start_link(
        maps:get(store, Fixture),
        #{keys => Keys, key_provider => Provider, dispose_inner => false}
    ),
    ok = sql_stream_store_crypto:ensure_schema(Store),
    [{fixture, Fixture}, {keys, Keys}, {store, Store}, {database, Database}, {provider, Provider} | Config].

append(Config, StreamId, MessageId) ->
    {ok, #append_result{}} = sql_stream_store:append_to_stream(
        ?config(store, Config),
        StreamId,
        ?EXPECTED_VERSION_ANY,
        [#new_stream_message{
            message_id = MessageId,
            type = <<"Invoice">>,
            json_data = ?PLAIN,
            json_metadata = undefined
        }]
    ),
    ok.

raw_json(Config, StreamId) ->
    with_conn(Config, fun(Conn) ->
        Result = param_query(
            Conn,
            "SELECT CAST(m.JsonData AS ntext) "
            "FROM dbo.Messages AS m "
            "INNER JOIN dbo.Streams AS s ON s.IdInternal = m.StreamIdInternal "
            "WHERE s.IdOriginal = ?",
            StreamId
        ),
        decode_odbc_text(selected_cell(Result))
    end).

message_count(Config, StreamId) ->
    with_conn(Config, fun(Conn) ->
        selected_int(param_query(
            Conn,
            "SELECT COUNT(*) FROM dbo.Messages AS m "
            "INNER JOIN dbo.Streams AS s ON s.IdInternal = m.StreamIdInternal "
            "WHERE s.IdOriginal = ?",
            StreamId
        ))
    end).

key_count(Config, StreamId) ->
    with_conn(Config, fun(Conn) ->
        selected_int(param_query(
            Conn,
            "SELECT COUNT(*) FROM dbo.StreamEncryptionKeys WHERE IdOriginal = ?",
            StreamId
        ))
    end).

insert_stream(Conn, Id, IdOriginal) when is_binary(IdOriginal) ->
    Utf16 = utf16(IdOriginal),
    {updated, 1} = odbc:param_query(
        Conn,
        "INSERT INTO dbo.Streams (Id, IdOriginal) VALUES (?, ?)",
        [
            {{sql_varchar, 42}, [Id]},
            {{sql_wvarchar, byte_size(Utf16) div 2}, [Utf16]}
        ],
        timeout()
    ),
    ok.

param_query(Conn, Sql, Id) ->
    Utf16 = utf16(Id),
    odbc:param_query(
        Conn,
        Sql,
        [{{sql_wvarchar, max(1, byte_size(Utf16) div 2)}, [Utf16]}],
        timeout()
    ).

with_conn(Config, Fun) ->
    {ok, Conn, _} = sql_stream_store_mssql_container:connect(?config(database, Config)),
    try
        Fun(Conn)
    after
        sql_stream_store_mssql_container:disconnect(Conn)
    end.

selected_cell({selected, _, [{Cell}]}) ->
    Cell;
selected_cell({selected, _, [[Cell]]}) ->
    Cell;
selected_cell(Other) ->
    ct:fail({raw_cell, Other}).

selected_int({selected, _, [{N}]}) when is_integer(N) ->
    N;
selected_int({selected, _, [[N]]}) when is_integer(N) ->
    N;
selected_int(Other) ->
    ct:fail({count, Other}).

decode_odbc_text(Bin) when is_binary(Bin) ->
    case byte_size(Bin) rem 2 =:= 0 andalso binary:match(Bin, <<0>>) =/= nomatch of
        true ->
            case unicode:characters_to_binary(Bin, {utf16, little}, utf8) of
                Utf8 when is_binary(Utf8) ->
                    Utf8;
                _ ->
                    Bin
            end;
        false ->
            Bin
    end;
decode_odbc_text(List) when is_list(List) ->
    case lists:member(0, List) andalso length(List) rem 2 =:= 0 of
        true ->
            decode_odbc_text(list_to_binary(List));
        false ->
            unicode:characters_to_binary(List)
    end.

utf16(Bin) ->
    unicode:characters_to_binary(Bin, utf8, {utf16, little}).

timeout() ->
    sql_stream_store_mssql_container:command_timeout().
