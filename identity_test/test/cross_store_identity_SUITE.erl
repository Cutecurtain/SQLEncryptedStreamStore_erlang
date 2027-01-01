%%%-------------------------------------------------------------------
%% @doc One stream, every wrapped store.
%%
%% Not part of root `rebar3 ct`. That would pin every driver into the
%% umbrella lock. Run:
%%
%%   ( cd identity_test && rebar3 ct )
%%
%% The same messages, the same metadata, and the same clock are written
%% through the crypto wrapper on in-memory, SQLite, Postgres, MySQL, and
%% SQL Server. The public read-back must be the same plaintext. The
%% column still holds an envelope. Postgres `jsonb` may insert spaces;
%% the decoded value is what has to match.
%% @end
%%%-------------------------------------------------------------------

-module(cross_store_identity_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

-export([suite/0, all/0, init_per_suite/1, end_per_suite/1]).
-export([same_plaintext_on_every_store/1]).

-define(CLOCK, 1700000000000000).
-define(STREAM, <<"orders/42">>).

suite() ->
    [{timetrap, {minutes, 20}}].

all() ->
    [same_plaintext_on_every_store].

init_per_suite(Config) ->
    ok = compile_support(),
    ok = start_apps(),
    Config.

end_per_suite(Config) ->
    remove_containers(),
    Config.

same_plaintext_on_every_store(_Config) ->
    try
        case start_stores() of
            {ok, Stores} ->
                try
                    compare_stores(Stores)
                after
                    stop_stores(Stores)
                end;
            {error, Started, Reason} ->
                stop_stores(Started),
                ct:fail({store_start, Reason})
        end
    after
        remove_containers()
    end.

compare_stores(Stores) ->
    Messages = [
        message(1, random_json(), random_json()),
        message(2, random_json(), random_json()),
        message(3, random_json(), random_json())
    ],
    Tail = [message(4, random_json(), random_json())],
    MaxAge = 3600,
    MaxCount = 17,
    MetaJson = random_json(),
    ct:pal("payloads ~p tail ~p meta ~p", [Messages, Tail, MetaJson]),
    Snapshots = [
        {Name, write_one(Name, Store, Messages, Tail, MaxAge, MaxCount, MetaJson)}
        || {Name, Store, _Stop, _Fixture, _Keys} <- Stores
    ],
    [{_FirstName, Expected} | Rest] = Snapshots,
    lists:foreach(
        fun({Name, Got}) ->
            case Got of
                Expected ->
                    ok;
                _ ->
                    ct:pal("~s differs~nexpected ~p~ngot ~p", [Name, Expected, Got]),
                    ct:fail({stream_differs, Name})
            end
        end,
        Rest
    ),
    Written = [json_view(M#new_stream_message.json_data) || M <- Messages ++ Tail],
    Written = [maps:get(json_data, View) || View <- maps:get(user_messages, Expected)],
    4 = length(maps:get(user_messages, Expected)),
    lists:foreach(
        fun({Name, Store, _Stop, _Fixture, _Keys}) ->
            ok = sql_stream_store_crypto:crypto_shred(Store, ?STREAM),
            {error, shredded} = sql_stream_store:read_stream_forwards(Store, ?STREAM, 0, 20, true),
            ct:pal("~s shredded", [Name])
        end,
        Stores
    ),
    ok.

write_one(Name, Store, Messages, Tail, MaxAge, MaxCount, MetaJson) ->
    try
        write_and_read(Store, Messages, Tail, MaxAge, MaxCount, MetaJson)
    catch
        Class:Reason:Stack ->
            ct:pal("~s failed ~p:~p~n~p", [Name, Class, Reason, Stack]),
            erlang:raise(Class, {store_failed, Name, Reason}, Stack)
    end.

write_and_read(Store, Messages, Tail, MaxAge, MaxCount, MetaJson) ->
    {ok, FirstAppend} = sql_stream_store:append_to_stream(
        Store,
        ?STREAM,
        ?EXPECTED_VERSION_NO_STREAM,
        Messages
    ),
    {ok, SecondAppend} = sql_stream_store:append_to_stream(Store, ?STREAM, 2, Tail),
    {ok, MetaResult} = sql_stream_store:set_stream_metadata(
        Store,
        ?STREAM,
        ?EXPECTED_VERSION_ANY,
        MaxAge,
        MaxCount,
        MetaJson
    ),
    {ok, UserPage} = sql_stream_store:read_stream_forwards(Store, ?STREAM, 0, 20, true),
    {ok, MetaPage} = sql_stream_store:read_stream_forwards(
        Store,
        <<"$$", ?STREAM/binary>>,
        0,
        20,
        true
    ),
    {ok, AllPage} = sql_stream_store:read_all_forwards(Store, 0, 20, true),
    {ok, Head} = sql_stream_store:read_head_position(Store),
    {ok, Meta} = sql_stream_store:get_stream_metadata(Store, ?STREAM),
    [MetaMessage] = MetaPage#read_stream_page.messages,
    #{
        first_version => FirstAppend#append_result.current_version,
        second_version => SecondAppend#append_result.current_version,
        metadata_version => MetaResult#set_stream_metadata_result.current_version,
        head_position => Head,
        user_messages => [message_view(Message) || Message <- UserPage#read_stream_page.messages],
        metadata_message => message_view(MetaMessage),
        all_messages => [message_view(Message) || Message <- AllPage#read_all_page.messages],
        metadata => metadata_view(Meta)
    }.

message(Number, JsonData, JsonMetadata) ->
    #new_stream_message{
        message_id = message_id(Number),
        type = <<"order-placed">>,
        json_data = JsonData,
        json_metadata = JsonMetadata
    }.

message_id(Number) ->
    Suffix = integer_to_binary(Number),
    Pad = 12 - byte_size(Suffix),
    <<"11111111-2222-3333-4444-", (binary:copy(<<"0">>, Pad))/binary, Suffix/binary>>.

message_view(#stream_message{} = Message) ->
    {ok, Data} = sql_stream_store:get_json_data(Message),
    #{
        stream_id => Message#stream_message.stream_id,
        message_id => Message#stream_message.message_id,
        stream_version => Message#stream_message.stream_version,
        position => Message#stream_message.position,
        created_utc => Message#stream_message.created_utc,
        type => Message#stream_message.type,
        json_data => json_view(Data),
        json_metadata => json_view(Message#stream_message.json_metadata)
    }.

metadata_view(#stream_metadata{} = Meta) ->
    #{
        stream_id => Meta#stream_metadata.stream_id,
        metadata_stream_version => Meta#stream_metadata.metadata_stream_version,
        max_age => Meta#stream_metadata.max_age,
        max_count => Meta#stream_metadata.max_count,
        metadata_json => json_view(Meta#stream_metadata.metadata_json)
    }.

json_view(undefined) ->
    undefined;
json_view(<<>>) ->
    empty;
json_view(Bin) when is_binary(Bin) ->
    json:decode(Bin).

random_json() ->
    iolist_to_binary(json:encode(#{
        <<"n">> => rand:uniform(1_000_000_000),
        <<"label">> => random_text(),
        <<"flag">> => rand:uniform(2) =:= 1,
        <<"amount">> => rand:uniform(10_000),
        <<"tags">> => [random_text(), null, rand:uniform(50)],
        <<"nested">> => #{
            <<"note">> => <<"line\nquote\"slash\\">>,
            <<"ok">> => false
        }
    })).

random_text() ->
    Bytes = crypto:strong_rand_bytes(12),
    iolist_to_binary(["r-", base64:encode(Bytes), "-", <<16#C3, 16#A4>>]).

compile_support() ->
    Root = project_root(),
    Sibling = filename:join(filename:dirname(Root), "SQLStreamStore_erlang"),
    Out = filename:join([Root, "_build", "identity", "fixtures"]),
    ok = filelib:ensure_dir(filename:join(Out, "keep")),
    true = code:add_patha(Out),
    lists:foreach(
        fun(Rel) ->
            File = filename:join(Sibling, Rel),
            case compile:file(File, [debug_info, return, {outdir, Out}, nowarn_deprecated_function]) of
                {ok, _, _} ->
                    ok;
                Error ->
                    ct:fail({compile, File, Error})
            end
        end,
        [
            "apps/sql_stream_store_in_memory/test/sql_stream_store_in_memory_fixture.erl",
            "apps/sql_stream_store_sqlite/test/sql_stream_store_sqlite_fixture.erl",
            "apps/sql_stream_store_postgres/test/sql_stream_store_postgres_container.erl",
            "apps/sql_stream_store_postgres/test/sql_stream_store_postgres_fixture.erl",
            "apps/sql_stream_store_mysql/test/sql_stream_store_mysql_container.erl",
            "apps/sql_stream_store_mysql/test/sql_stream_store_mysql_fixture.erl",
            "apps/sql_stream_store_mssql/test/sql_stream_store_mssql_container.erl",
            "apps/sql_stream_store_mssql/test/sql_stream_store_mssql_fixture.erl"
        ]
    ).

project_root() ->
    project_root(filename:absname("")).

project_root(Dir) ->
    case filelib:is_dir(filename:join(Dir, "apps")) andalso
        filelib:is_dir(filename:join(Dir, "identity_test")) of
        true ->
            Dir;
        false ->
            Parent = filename:dirname(Dir),
            true = Parent =/= Dir,
            project_root(Parent)
    end.

start_apps() ->
    lists:foreach(
        fun(App) ->
            {ok, _} = application:ensure_all_started(App)
        end,
        [
            sql_stream_store_crypto,
            sql_stream_store_crypto_postgres,
            sql_stream_store_crypto_mysql,
            sql_stream_store_crypto_mssql,
            sql_stream_store_crypto_sqlite,
            sql_stream_store_in_memory,
            sql_stream_store_sqlite,
            sql_stream_store_postgres,
            sql_stream_store_mysql,
            sql_stream_store_mssql
        ]
    ).

start_stores() ->
    ok = utf8mb4_server(),
    Specs = [
        {in_memory, fun sql_stream_store_in_memory_fixture:start/0, fun sql_stream_store_in_memory_fixture:stop/1},
        {sqlite, fun sql_stream_store_sqlite_fixture:start/0, fun sql_stream_store_sqlite_fixture:stop/1},
        {postgres, fun sql_stream_store_postgres_fixture:start/0, fun sql_stream_store_postgres_fixture:stop/1},
        {mysql, fun sql_stream_store_mysql_fixture:start/0, fun sql_stream_store_mysql_fixture:stop/1},
        {mssql, fun sql_stream_store_mssql_fixture:start/0, fun sql_stream_store_mssql_fixture:stop/1}
    ],
    start_stores(Specs, []).

start_stores([], Acc) ->
    {ok, lists:reverse(Acc)};
start_stores([{Name, Start, Stop} | Rest], Acc) ->
    case Start() of
        {ok, Fixture} ->
            ok = set_clock(Fixture),
            case wrap(Name, Fixture) of
                {ok, Store, Keys} ->
                    start_stores(Rest, [{Name, Store, Stop, Fixture, Keys} | Acc]);
                {error, Reason} ->
                    _ = Stop(Fixture),
                    {error, Acc, {Name, Reason}}
            end;
        {error, Reason} ->
            {error, Acc, {Name, Reason}}
    end.

wrap(in_memory, Fixture) ->
    {ok, Keys} = sql_stream_store_crypto_keys_memory:start_link(),
    wrap_store(maps:get(store, Fixture), Keys);
wrap(sqlite, Fixture) ->
    {ok, Keys} = sql_stream_store_crypto_sqlite:start_link(#{file => maps:get(path, Fixture)}),
    wrap_store(maps:get(store, Fixture), Keys);
wrap(postgres, Fixture) ->
    Database = maps:get(database, Fixture),
    Connect = fun() -> sql_stream_store_postgres_container:connect(Database) end,
    {ok, Keys} = sql_stream_store_crypto_postgres:start_link(#{
        connect => Connect,
        schema => maps:get(schema, Fixture)
    }),
    wrap_store(maps:get(store, Fixture), Keys);
wrap(mysql, Fixture) ->
    Database = maps:get(database, Fixture),
    {ok, Keys} = sql_stream_store_crypto_mysql:start_link(#{connect => mysql_connect(Database)}),
    wrap_store(maps:get(store, Fixture), Keys);
wrap(mssql, Fixture) ->
    Database = maps:get(database, Fixture),
    Connect = fun() -> sql_stream_store_mssql_container:connect(Database) end,
    {ok, Keys} = sql_stream_store_crypto_mssql:start_link(#{connect => Connect}),
    wrap_store(maps:get(store, Fixture), Keys).

wrap_store(EventStore, Keys) ->
    {ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
        kid => <<"test">>,
        key => crypto:strong_rand_bytes(32)
    }),
    case sql_stream_store_crypto:start_link(EventStore, #{
        keys => Keys,
        key_provider => Provider,
        dispose_inner => false
    }) of
        {ok, Store} ->
            case sql_stream_store_crypto:ensure_schema(Store) of
                ok ->
                    {ok, Store, Keys};
                {error, Reason} ->
                    _ = sql_stream_store:dispose(Store),
                    {error, Reason}
            end;
        {error, Reason} ->
            {error, Reason}
    end.

mysql_connect(Database) ->
    Opts = lists:keystore(
        query_timeout,
        1,
        sql_stream_store_mysql_container:connection_opts(Database),
        {query_timeout, 120000}
    ),
    fun() -> mysql:start_link(Opts) end.

%% MySQL 5.6 creates the database as latin1 unless the server default
%% is utf8mb4. Procedure parameters then reject a non-ascii stream id.
utf8mb4_server() ->
    ok = sql_stream_store_mysql_container:ensure_started(),
    {ok, Conn} = mysql:start_link(sql_stream_store_mysql_container:connection_opts(undefined)),
    try
        ok = mysql:query(Conn, <<"SET GLOBAL character_set_server = utf8mb4">>),
        ok = mysql:query(Conn, <<"SET GLOBAL collation_server = utf8mb4_unicode_ci">>)
    after
        try mysql:stop(Conn) of
            _ -> ok
        catch
            _:_ -> ok
        end
    end.

set_clock(Fixture) ->
    Set = maps:get(set_utc_now, Fixture),
    Set(fun() -> ?CLOCK end).

stop_stores(Stores) ->
    lists:foreach(
        fun
            ({_Name, Store, Stop, Fixture, Keys}) ->
                try sql_stream_store:dispose(Store) of
                    _ -> ok
                catch
                    _:_ -> ok
                end,
                try Stop(Fixture) of
                    _ -> ok
                catch
                    _:_ -> ok
                end,
                stop_keys(Keys);
            (_) ->
                ok
        end,
        Stores
    ).

stop_keys({keys, _, #{pid := Pid}}) when is_pid(Pid) ->
    try gen_server:stop(Pid) of
        _ -> ok
    catch
        _:_ -> ok
    end;
stop_keys(_) ->
    ok.

remove_containers() ->
    lists:foreach(
        fun(Mod) ->
            case code:is_loaded(Mod) of
                false ->
                    ok;
                _ ->
                    try Mod:remove_if_used() of
                        _ -> ok
                    catch
                        _:_ -> ok
                    end
            end
        end,
        [
            sql_stream_store_postgres_container,
            sql_stream_store_mysql_container,
            sql_stream_store_mssql_container
        ]
    ),
    os:cmd(
        "docker rm -f sql-stream-store-tests-postgres "
        "sql-stream-store-tests-mysql "
        "sql-stream-store-tests-mssql "
        ">/dev/null 2>&1"
    ),
    ok.
