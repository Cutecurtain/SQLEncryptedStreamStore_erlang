%%%-------------------------------------------------------------------
%% @doc Postgres key adapter against the sibling fixture.
%%
%% Does not start a second container. The adapter opens its own
%% connection. Raw column reads do too. `{error, shredded}` is asserted
%% on the wrapper, never as an adapter return.
%% @end
%%%-------------------------------------------------------------------

-module(postgres_keys_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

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
    insert_conflict_is_duplicate/1,
    select_missing_is_empty/1,
    link_missing_is_not_an_error/1,
    bad_sql_is_not_duplicate/1,
    unique_violation_is_duplicate/1
]).

-define(MESSAGE_ID, <<"00000000-0000-0000-0000-000000000001">>).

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
        insert_conflict_is_duplicate,
        select_missing_is_empty,
        link_missing_is_not_an_error,
        bad_sql_is_not_duplicate,
        unique_violation_is_duplicate
    ].

init_per_suite(Config) ->
    ok = load_app(sql_stream_store_postgres),
    {ok, _} = application:ensure_all_started(sql_stream_store_crypto),
    Config.

end_per_suite(_Config) ->
    remove_postgres_container().

init_per_testcase(ensure_schema_twice, Config) ->
    start(Config, false);
init_per_testcase(_Case, Config) ->
    start(Config, true).

end_per_testcase(_Case, Config) ->
    stop_store(?config(store, Config)),
    stop_fixture(?config(fixture, Config)),
    ok.

ensure_schema_twice(Config) ->
    Store = ?config(store, Config),
    ok = sql_stream_store_crypto:ensure_schema(Store),
    ok = sql_stream_store_crypto:ensure_schema(Store).

append_stores_envelope_not_plaintext(Config) ->
    StreamId = <<"append-envelope">>,
    ok = append(Config, StreamId),
    Json = raw_json(Config, StreamId),
    nomatch = binary:match(Json, ?DEFAULT_JSON_DATA),
    Map = json:decode(Json),
    <<"AES-256-GCM">> = maps:get(<<"alg">>, Map),
    1 = maps:get(<<"v">>, Map).

read_returns_original(Config) ->
    StreamId = <<"read-original">>,
    ok = append(Config, StreamId),
    {ok, #read_stream_page{messages = [Message]}} =
        sql_stream_store:read_stream_forwards(?config(store, Config), StreamId, 0, 10, true),
    ?DEFAULT_JSON_DATA = Message#stream_message.json_data.

shred_leaves_ciphertext_and_read_fails(Config) ->
    StreamId = <<"shred-me">>,
    ok = append(Config, StreamId),
    ok = sql_stream_store_crypto:crypto_shred(?config(store, Config), StreamId),
    1 = message_count(Config, StreamId),
    Json = raw_json(Config, StreamId),
    nomatch = binary:match(Json, ?DEFAULT_JSON_DATA),
    Map = json:decode(Json),
    <<"AES-256-GCM">> = maps:get(<<"alg">>, Map),
    1 = maps:get(<<"v">>, Map),
    {error, shredded} =
        sql_stream_store:read_stream_forwards(?config(store, Config), StreamId, 0, 10, true).

set_stream_metadata_keeps_maxage(Config) ->
    StreamId = <<"meta">>,
    {ok, #set_stream_metadata_result{}} =
        sql_stream_store:set_stream_metadata(
            ?config(store, Config),
            StreamId,
            ?EXPECTED_VERSION_ANY,
            60,
            undefined,
            undefined
        ),
    Json = raw_json(Config, <<"$$", StreamId/binary>>),
    true = binary:match(Json, <<"\"MaxAge\":">>) =/= nomatch.

get_or_create_twice_one_row(Config) ->
    Keys = ?config(keys, Config),
    Id = <<"one-key">>,
    Ctx = #{provider => ?config(provider, Config)},
    {ok, #{key_material := Key, algorithm := <<"AES-256-GCM">>, wrapped := false}} =
        sql_stream_store_crypto_keys:get_or_create(Keys, Id, Ctx),
    true = is_binary(Key),
    32 = byte_size(Key),
    {ok, #{key_material := Key, algorithm := <<"AES-256-GCM">>, wrapped := false}} =
        sql_stream_store_crypto_keys:get_or_create(Keys, Id, Ctx),
    1 = key_count(Config, Id).

delete_stream_removes_key(Config) ->
    Keys = ?config(keys, Config),
    StreamId = <<"delete-me">>,
    ok = append(Config, StreamId),
    {ok, #{key_material := Key}} = sql_stream_store_crypto_keys:read_key(
        Keys, StreamId, #{provider => ?config(provider, Config)}
    ),
    true = is_binary(Key),
    ok = sql_stream_store:delete_stream(?config(store, Config), StreamId, ?EXPECTED_VERSION_ANY),
    0 = key_count(Config, StreamId),
    shredded = sql_stream_store_crypto_keys:read_key(Keys, StreamId).

insert_conflict_is_duplicate(Config) ->
    State = keys_state(Config),
    Id = <<"dup-id">>,
    Key = crypto:strong_rand_bytes(32),
    Params = [{text, Id}, {bytes, Key}, {text, <<"AES-256-GCM">>}],
    {ok, [[Key, <<"AES-256-GCM">>, false]]} =
        sql_stream_store_crypto_postgres:exec(State, statement(insert_key), Params),
    duplicate = sql_stream_store_crypto_postgres:exec(State, statement(insert_key), Params),
    {ok, [[Key, <<"AES-256-GCM">>, false]]} =
        sql_stream_store_crypto_postgres:exec(State, statement(select_key), [{text, Id}]),
    1 = key_count(Config, Id).

select_missing_is_empty(Config) ->
    State = keys_state(Config),
    Id = <<"missing">>,
    {ok, []} = sql_stream_store_crypto_postgres:exec(State, statement(select_key), [{text, Id}]),
    shredded = sql_stream_store_crypto_keys:read_key(?config(keys, Config), Id).

link_missing_is_not_an_error(Config) ->
    ok = sql_stream_store_crypto_keys:link_internal(?config(keys, Config), <<"no-such-stream">>).

bad_sql_is_not_duplicate(Config) ->
    State = keys_state(Config),
    {error, Reason} = sql_stream_store_crypto_postgres:exec(
        State,
        <<"SELECT nope FROM dbo.stream_encryption_keys">>,
        []
    ),
    false = Reason =:= duplicate.

%% No `ON CONFLICT`. The driver raises SQLSTATE 23505. Spiked tuple is
%% `{error, {error, error, <<"23505">>, unique_violation, _, _}}`.
unique_violation_is_duplicate(Config) ->
    State = keys_state(Config),
    Id = <<"uq-raise">>,
    Key = crypto:strong_rand_bytes(32),
    Sql = <<
        "INSERT INTO dbo.stream_encryption_keys (id_original, key_material, algorithm) "
        "VALUES ($1, $2, $3)"
    >>,
    Params = [{text, Id}, {bytes, Key}, {text, <<"AES-256-GCM">>}],
    {ok, 1} = sql_stream_store_crypto_postgres:exec(State, Sql, Params),
    duplicate = sql_stream_store_crypto_postgres:exec(State, Sql, Params).

start(Config, Ensure) ->
    {ok, Fixture} = sql_stream_store_postgres_fixture:start(),
    try
        started(Config, Fixture, Ensure)
    catch
        Class:Reason:Stack ->
            stop_fixture(Fixture),
            remove_postgres_container(),
            erlang:raise(Class, Reason, Stack)
    end.

stop_fixture(undefined) ->
    ok;
stop_fixture(Fixture) ->
    try sql_stream_store_postgres_fixture:stop(Fixture) of
        _ -> ok
    catch
        _:_ -> ok
    end.

remove_postgres_container() ->
    try sql_stream_store_postgres_container:remove_if_used() of
        _ -> ok
    catch
        _:_ -> ok
    end,
    os:cmd("docker rm -f sql-stream-store-tests-postgres >/dev/null 2>&1"),
    ok.

started(Config, Fixture, Ensure) ->
    Database = maps:get(database, Fixture),
    Connect = fun() -> sql_stream_store_postgres_container:connect(Database) end,
    {ok, Keys} = sql_stream_store_crypto_postgres:start_link(#{
        connect => Connect,
        schema => maps:get(schema, Fixture)
    }),
    {ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
        kid => <<"test">>,
        key => crypto:strong_rand_bytes(32)
    }),
    {ok, Store} = sql_stream_store_crypto:start_link(
        maps:get(store, Fixture),
        #{keys => Keys, key_provider => Provider}
    ),
    case Ensure of
        true ->
            ok = sql_stream_store_crypto:ensure_schema(Store);
        false ->
            ok
    end,
    [{fixture, Fixture}, {keys, Keys}, {store, Store}, {connect, Connect}, {provider, Provider} | Config].

stop_store({store, _, Pid} = Store) ->
    _ = sql_stream_store:dispose(Store),
    try gen_server:stop(Pid) of
        _ ->
            ok
    catch
        _:_ ->
            ok
    end;
stop_store(_) ->
    ok.

append(Config, StreamId) ->
    {ok, #append_result{}} = sql_stream_store:append_to_stream(
        ?config(store, Config),
        StreamId,
        ?EXPECTED_VERSION_ANY,
        [#new_stream_message{
            message_id = ?MESSAGE_ID,
            type = <<"test">>,
            json_data = ?DEFAULT_JSON_DATA,
            json_metadata = undefined
        }]
    ),
    ok.

raw_json(Config, StreamId) ->
    [Row] = query(
        Config,
        <<"SELECT m.json_data::text "
          "FROM dbo.messages AS m "
          "JOIN dbo.streams AS s ON s.id_internal = m.stream_id_internal "
          "WHERE s.id_original = $1">>,
        [StreamId]
    ),
    text_cell(Row).

message_count(Config, StreamId) ->
    [Row] = query(
        Config,
        <<"SELECT count(*)::int "
          "FROM dbo.messages AS m "
          "JOIN dbo.streams AS s ON s.id_internal = m.stream_id_internal "
          "WHERE s.id_original = $1">>,
        [StreamId]
    ),
    int_cell(Row).

key_count(Config, Id) ->
    [Row] = query(
        Config,
        <<"SELECT count(*)::int FROM dbo.stream_encryption_keys WHERE id_original = $1">>,
        [Id]
    ),
    int_cell(Row).

query(Config, Sql, Params) ->
    Connect = ?config(connect, Config),
    {ok, Conn} = Connect(),
    try epgsql:equery(Conn, Sql, Params) of
        {ok, _Cols, Rows} when is_list(Rows) ->
            Rows;
        {ok, _Count, _Cols, Rows} when is_list(Rows) ->
            Rows;
        Other ->
            ct:fail({query, Sql, Other})
    after
        _ = epgsql:close(Conn)
    end.

text_cell({Text}) ->
    text_cell(Text);
text_cell(Text) when is_binary(Text) ->
    Text;
text_cell(Text) when is_list(Text) ->
    unicode:characters_to_binary(Text).

int_cell({N}) ->
    int_cell(N);
int_cell(N) when is_integer(N) ->
    N.

keys_state(Config) ->
    {keys, sql_stream_store_crypto_postgres, State} = ?config(keys, Config),
    State.

statement(Op) ->
    Priv = code:priv_dir(sql_stream_store_crypto_postgres),
    Path = filename:join(Priv, "stream_encryption_keys.sql"),
    {ok, Bin} = file:read_file(Path),
    {ok, Ops} = sql_stream_store_crypto_keys:split_script(Bin),
    {ok, Sql} = sql_stream_store_crypto_keys:apply_schema(maps:get(Op, Ops), <<"dbo">>),
    Sql.

load_app(App) ->
    case application:load(App) of
        ok ->
            ok;
        {error, {already_loaded, App}} ->
            ok
    end.
