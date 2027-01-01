%%%-------------------------------------------------------------------
%% @doc The 2.1.2 appup upgrades from 2.1.1, 2.1.0, 2.0.0, and 1.1.0.
%% local_key is loaded before the store is updated, and the store
%% update names those modules as DepMods.
%% @end
%%%-------------------------------------------------------------------

-module(appup_SUITE).

-export([
    all/0,
    appup_loads_local_key_before_store/1,
    code_change_from_2_0_0_moves_key_into_process/1,
    code_change_fills_wrap_defaults/1,
    code_change_takes_provider_from_env/1
]).

all() ->
    [
        appup_loads_local_key_before_store,
        code_change_from_2_0_0_moves_key_into_process,
        code_change_fills_wrap_defaults,
        code_change_takes_provider_from_env
    ].

appup_loads_local_key_before_store(_Config) ->
    %% rebar3 does not copy .appup into ebin. The published file lives
    %% in src, beside the .app.src. code:lib_dir is the application
    %% root in the test build, which contains that src directory.
    File = filename:join([
        code:lib_dir(sql_stream_store_crypto),
        "src",
        "sql_stream_store_crypto.appup"
    ]),
    true = filelib:is_file(File),
    {ok, [{Vsn, Up, Down}]} = file:consult(File),
    "2.1.2" = Vsn,
    {_, []} = lists:keyfind("2.1.1", 1, Up),
    {_, []} = lists:keyfind("2.1.1", 1, Down),
    lists:foreach(
        fun(From) ->
            {_, Instructions} = lists:keyfind(From, 1, Up),
            assert_local_key_before_store(Instructions)
        end,
        ["2.1.0", "2.0.0"]
    ),
    {_, From110} = lists:keyfind("1.1.0", 1, Up),
    true = lists:member({add_module, sql_stream_store_crypto_local_key}, From110),
    assert_store_depends(From110),
    {_, _} = lists:keyfind("2.1.0", 1, Down),
    {_, _} = lists:keyfind("2.0.0", 1, Down),
    {_, _} = lists:keyfind("1.1.0", 1, Down).

assert_local_key_before_store(Instructions) ->
    LoadAt = index_of({load_module, sql_stream_store_crypto_local_key}, Instructions),
    StoreAt = store_update_index(Instructions),
    true = is_integer(LoadAt),
    true = is_integer(StoreAt),
    true = LoadAt < StoreAt,
    assert_store_depends(Instructions).

assert_store_depends(Instructions) ->
    Store = lists:keyfind(sql_stream_store_crypto_store, 2, Instructions),
    {update, sql_stream_store_crypto_store, {advanced, []}, DepMods} = Store,
    true = lists:member(sql_stream_store_crypto_local_key, DepMods),
    true = lists:member(sql_stream_store_crypto_keys, DepMods).

index_of(Item, List) ->
    index_of(Item, List, 1).

index_of(_Item, [], _N) ->
    not_found;
index_of(Item, [Item | _], N) ->
    N;
index_of(Item, [_ | Rest], N) ->
    index_of(Item, Rest, N + 1).

store_update_index(Instructions) ->
    store_update_index(Instructions, 1).

store_update_index([], _N) ->
    not_found;
store_update_index([{update, sql_stream_store_crypto_store, _, _} | _], N) ->
    N;
store_update_index([_ | Rest], N) ->
    store_update_index(Rest, N + 1).

code_change_from_2_0_0_moves_key_into_process(_Config) ->
    %% 2.0.0 local_key:start_link returned the key map, not a pid.
    %% After local_key is loaded, store code_change must call the new
    %% start_link and keep the bytes out of the wrapper state.
    Key = crypto:strong_rand_bytes(32),
    OldProvider = {provider, sql_stream_store_crypto_local_key, #{
        kid => <<"local-1">>,
        key => Key,
        previous => []
    }},
    Old = (old_state())#{key_provider => OldProvider, group_for => undefined, binds => #{}},
    {ok, New} = sql_stream_store_crypto_store:code_change("2.0.0", Old, []),
    {provider, sql_stream_store_crypto_local_key, Pid} = maps:get(key_provider, New),
    true = is_pid(Pid),
    Status = lists:flatten(io_lib:format("~p", [sys:get_status(Pid)])),
    nomatch = string:find(Status, binary_to_list(Key)),
    sql_stream_store_crypto_local_key:stop(Pid).

code_change_fills_wrap_defaults(_Config) ->
    ok = application:unset_env(sql_stream_store_crypto, key_provider),
    Old = old_state(),
    {ok, New} = sql_stream_store_crypto_store:code_change("1.1.0", Old, []),
    undefined = maps:get(key_provider, New),
    undefined = maps:get(group_for, New),
    true = is_map(maps:get(binds, New)),
    {error, key_provider_required} =
        sql_stream_store_crypto_keys:get_or_create(
            {keys, sql_stream_store_crypto_keys_memory, ets:new(upgrade_keys, [set])},
            <<"s">>,
            #{provider => maps:get(key_provider, New)}
        ).

code_change_takes_provider_from_env(_Config) ->
    {ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
        kid => <<"local-1">>,
        key => crypto:strong_rand_bytes(32)
    }),
    ok = application:set_env(sql_stream_store_crypto, key_provider, Provider),
    try
        {ok, New} = sql_stream_store_crypto_store:code_change("1.1.0", old_state(), []),
        Provider = maps:get(key_provider, New)
    after
        application:unset_env(sql_stream_store_crypto, key_provider),
        {provider, _, Pid} = Provider,
        sql_stream_store_crypto_local_key:stop(Pid)
    end.

old_state() ->
    #{
        inner => undefined,
        keys => undefined,
        encrypt_metadata => true,
        on_shredded => error,
        redact_payload => <<"{}">>,
        dispose_inner => true,
        aad => true,
        disposed => false,
        subscriptions => [],
        notifier => undefined,
        notifier_ref => undefined
    }.
