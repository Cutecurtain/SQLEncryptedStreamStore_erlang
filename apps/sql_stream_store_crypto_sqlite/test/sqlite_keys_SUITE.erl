%%%-------------------------------------------------------------------
%% @doc SQLite key adapter against a temp file. No Docker.
%%
%% The store and the adapter each open the file. This suite does not
%% take the store connection. Ciphertext is read on a third connection.
%% @end
%%%-------------------------------------------------------------------

-module(sqlite_keys_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

-export([
    suite/0,
    all/0,
    init_per_testcase/2,
    end_per_testcase/2,
    ensure_schema_twice/1,
    append_stores_envelope_not_plaintext/1,
    read_returns_original/1,
    shred_leaves_ciphertext_and_read_fails/1,
    set_stream_metadata_keeps_maxage/1,
    get_or_create_twice_one_row/1,
    delete_stream_removes_key/1,
    linked_internal_id_after_append/1
]).

suite() ->
    [{timetrap, {seconds, 60}}].

all() ->
    [
        ensure_schema_twice,
        append_stores_envelope_not_plaintext,
        read_returns_original,
        shred_leaves_ciphertext_and_read_fails,
        set_stream_metadata_keeps_maxage,
        get_or_create_twice_one_row,
        delete_stream_removes_key,
        linked_internal_id_after_append
    ].

init_per_testcase(ensure_schema_twice, Config) ->
    start_case(Config, false);
init_per_testcase(_Name, Config) ->
    start_case(Config, true).

end_per_testcase(_Name, Config) ->
    stop_store(proplists:get_value(store, Config)),
    stop_keys(proplists:get_value(keys, Config)),
    delete_file(proplists:get_value(path, Config)),
    ok.

ensure_schema_twice(Config) ->
    Store = ?config(store, Config),
    ok = sql_stream_store_crypto:ensure_schema(Store),
    ok = sql_stream_store_crypto:ensure_schema(Store).

append_stores_envelope_not_plaintext(Config) ->
    Plain = marker(<<"append">>),
    MessageId = <<"00000000-0000-0000-0000-000000000001">>,
    ok = append(Config, <<"orders">>, MessageId, Plain),
    Stored = json_data(?config(path, Config), MessageId),
    nomatch = binary:match(Stored, <<"PLAINTEXT-MARKER-append">>),
    nomatch = binary:match(Stored, Plain),
    Map = json:decode(Stored),
    1 = maps:get(<<"v">>, Map),
    <<"AES-256-GCM">> = maps:get(<<"alg">>, Map).

read_returns_original(Config) ->
    Plain = marker(<<"read">>),
    ok = append(Config, <<"orders">>, <<"00000000-0000-0000-0000-000000000002">>, Plain),
    {ok, #read_stream_page{status = success, messages = [Message]}} =
        sql_stream_store:read_stream_forwards(?config(store, Config), <<"orders">>, 0, 10, true),
    Plain = Message#stream_message.json_data.

shred_leaves_ciphertext_and_read_fails(Config) ->
    Plain = marker(<<"shred">>),
    MessageId = <<"00000000-0000-0000-0000-000000000003">>,
    StreamId = <<"orders">>,
    ok = append(Config, StreamId, MessageId, Plain),
    ok = sql_stream_store_crypto:crypto_shred(?config(store, Config), StreamId),
    [[1]] = q(?config(path, Config),
        <<"SELECT COUNT(*) FROM messages WHERE event_id = ?1">>,
        [{text, MessageId}]),
    Stored = json_data(?config(path, Config), MessageId),
    nomatch = binary:match(Stored, <<"PLAINTEXT-MARKER-shred">>),
    {error, shredded} =
        sql_stream_store:read_stream_forwards(?config(store, Config), StreamId, 0, 10, true).

set_stream_metadata_keeps_maxage(Config) ->
    Store = ?config(store, Config),
    StreamId = <<"orders">>,
    {ok, #set_stream_metadata_result{}} =
        sql_stream_store:set_stream_metadata(Store, StreamId, ?EXPECTED_VERSION_ANY, 60, undefined, undefined),
    MetaId = <<"$$", StreamId/binary>>,
    [[Body]] = q(?config(path, Config),
        <<"SELECT messages.json_data FROM messages "
          "JOIN streams ON streams.id_internal = messages.stream_id_internal "
          "WHERE streams.id_original = ?1">>,
        [{text, MetaId}]),
    true = binary:match(to_bin(Body), <<"\"MaxAge\":">>) =/= nomatch.

get_or_create_twice_one_row(Config) ->
    Keys = ?config(keys, Config),
    StreamId = <<"orders">>,
    Ctx = #{provider => ?config(provider, Config)},
    {ok, #{key_material := First, algorithm := <<"AES-256-GCM">>, wrapped := false}} =
        sql_stream_store_crypto_keys:get_or_create(Keys, StreamId, Ctx),
    {ok, #{key_material := Second, algorithm := <<"AES-256-GCM">>, wrapped := false}} =
        sql_stream_store_crypto_keys:get_or_create(Keys, StreamId, Ctx),
    true = is_binary(First),
    32 = byte_size(First),
    First = Second,
    [[1]] = q(?config(path, Config), <<"SELECT COUNT(*) FROM stream_encryption_keys">>, []).

delete_stream_removes_key(Config) ->
    Store = ?config(store, Config),
    Keys = ?config(keys, Config),
    StreamId = <<"orders">>,
    ok = append(Config, StreamId, <<"00000000-0000-0000-0000-000000000004">>, marker(<<"del">>)),
    {ok, #{key_material := Key}} = sql_stream_store_crypto_keys:read_key(
        Keys, StreamId, #{provider => ?config(provider, Config)}
    ),
    true = is_binary(Key),
    ok = sql_stream_store:delete_stream(Store, StreamId, ?EXPECTED_VERSION_ANY),
    [] = q(?config(path, Config),
        <<"SELECT id_original FROM stream_encryption_keys WHERE id_original = ?1">>,
        [{text, StreamId}]),
    shredded = sql_stream_store_crypto_keys:read_key(Keys, StreamId).

linked_internal_id_after_append(Config) ->
    Store = ?config(store, Config),
    Keys = ?config(keys, Config),
    StreamId = <<"orders">>,
    ok = append(Config, StreamId, <<"00000000-0000-0000-0000-000000000005">>, marker(<<"link">>)),
    [[Internal]] = q(?config(path, Config),
        <<"SELECT stream_id_internal FROM stream_encryption_keys WHERE id_original = ?1">>,
        [{text, StreamId}]),
    true = is_integer(Internal),
    true = Internal > 0,
    ok = sql_stream_store:delete_stream(Store, StreamId, ?EXPECTED_VERSION_ANY),
    [] = q(?config(path, Config),
        <<"SELECT id_original FROM stream_encryption_keys WHERE id_original = ?1">>,
        [{text, StreamId}]),
    shredded = sql_stream_store_crypto_keys:read_key(Keys, StreamId).

start_case(Config, Ensure) ->
    {ok, _} = application:ensure_all_started(crypto),
    {ok, _} = application:ensure_all_started(esqlite),
    ok = load_app(sql_stream_store_crypto),
    ok = load_app(sql_stream_store_sqlite),
    Path = temp_path(),
    Tracking = atomics:new(1, [{signed, true}]),
    atomics:put(Tracking, 1, 0),
    case sql_stream_store_sqlite_store:start(#{
        path => Path,
        get_utc_now => fun() -> erlang:system_time(microsecond) end,
        disable_deletion_tracking => Tracking
    }) of
        {ok, StorePid} ->
            case sql_stream_store_sqlite_store:create_schema_if_not_exists(StorePid) of
                ok ->
                    finish_start(Config, Path, StorePid, Ensure);
                {error, Reason} ->
                    _ = sql_stream_store_sqlite_store:dispose(StorePid),
                    delete_file(Path),
                    error(Reason)
            end;
        {error, Reason} ->
            delete_file(Path),
            error(Reason)
    end.

finish_start(Config, Path, StorePid, Ensure) ->
    EventStore = sql_stream_store:store(sql_stream_store_sqlite_store, StorePid),
    {ok, Keys} = sql_stream_store_crypto_sqlite:start_link(#{file => list_to_binary(Path)}),
    {ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
        kid => <<"test">>,
        key => crypto:strong_rand_bytes(32)
    }),
    {ok, Store} = sql_stream_store_crypto:start_link(
        EventStore,
        #{keys => Keys, key_provider => Provider}
    ),
    case Ensure of
        true ->
            ok = sql_stream_store_crypto:ensure_schema(Store);
        false ->
            ok
    end,
    [{path, Path}, {keys, Keys}, {store, Store}, {provider, Provider} | Config].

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

json_data(Path, MessageId) ->
    [[Raw]] = q(Path, <<"SELECT json_data FROM messages WHERE event_id = ?1">>, [{text, MessageId}]),
    to_bin(Raw).

q(Path, Sql, Params) ->
    {ok, Conn} = esqlite3:open(Path),
    try
        ok = esqlite3:exec(Conn, <<"PRAGMA busy_timeout = 5000;">>),
        esqlite3:q(Conn, Sql, Params)
    after
        _ = esqlite3:close(Conn)
    end.

to_bin(Bin) when is_binary(Bin) ->
    Bin;
to_bin(List) when is_list(List) ->
    iolist_to_binary(List).

marker(Name) ->
    <<"{\"data\":\"PLAINTEXT-MARKER-", Name/binary, "\"}">>.

load_app(App) ->
    case application:load(App) of
        ok ->
            ok;
        {error, {already_loaded, App}} ->
            ok
    end.

%% `/tmp/opencode` is the local harness directory. GitHub Actions does
%% not have it. `esqlite3:open/1` exits 14 (`SQLITE_CANTOPEN`) when the
%% parent is missing, so the empty file is created here.
temp_path() ->
    Dir = temp_dir(),
    ok = filelib:ensure_dir(filename:join(Dir, "keep")),
    Path = filename:join(
        Dir,
        "sqlite-keys-" ++ integer_to_list(erlang:unique_integer([positive])) ++ ".db"
    ),
    {ok, Fd} = file:open(Path, [write, exclusive]),
    ok = file:close(Fd),
    Path.

temp_dir() ->
    case os:getenv("TMPDIR") of
        false ->
            preferred_dir();
        "" ->
            preferred_dir();
        Dir ->
            Dir
    end.

preferred_dir() ->
    case file:make_dir("/tmp/opencode") of
        ok ->
            "/tmp/opencode";
        {error, eexist} ->
            case filelib:is_dir("/tmp/opencode") of
                true ->
                    "/tmp/opencode";
                false ->
                    "/tmp"
            end;
        {error, _} ->
            "/tmp"
    end.

stop_store(undefined) ->
    ok;
stop_store({store, _, Pid} = Store) ->
    try sql_stream_store:dispose(Store) of
        _ ->
            ok
    catch
        _:_ ->
            ok
    end,
    try gen_server:stop(Pid) of
        _ ->
            ok
    catch
        _:_ ->
            ok
    end,
    ok;
stop_store(_) ->
    ok.

stop_keys(undefined) ->
    ok;
stop_keys({keys, _, #{pid := Pid}}) when is_pid(Pid) ->
    true = supervised(Pid),
    Ref = erlang:monitor(process, Pid),
    ok = stop_pid(Pid),
    receive
        {'DOWN', Ref, process, Pid, _} ->
            ok
    end,
    %% The pool handles the same DOWN. A sys call is processed after
    %% that message, so the child is gone without a sleep.
    _ = sys:get_status(sql_stream_store_crypto_sqlite_pool),
    false = supervised(Pid),
    false = is_process_alive(Pid),
    ok;
stop_keys({keys, _, Pid}) when is_pid(Pid) ->
    stop_pid(Pid);
stop_keys(_) ->
    ok.

stop_pid(Pid) ->
    try gen_server:stop(Pid) of
        _ ->
            ok
    catch
        _:_ ->
            ok
    end,
    ok.

supervised(Pid) ->
    lists:any(fun({_, Child, _, _}) -> Child =:= Pid end,
        supervisor:which_children(sql_stream_store_crypto_sqlite_pool)).

delete_file(undefined) ->
    ok;
delete_file(Path) when is_list(Path) ->
    lists:foreach(fun file:delete/1, [
        Path,
        Path ++ "-wal",
        Path ++ "-shm",
        Path ++ "-journal"
    ]),
    ok.
