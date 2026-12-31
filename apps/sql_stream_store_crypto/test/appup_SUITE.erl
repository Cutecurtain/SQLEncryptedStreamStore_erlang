%%%-------------------------------------------------------------------
%% @doc The 2.1.0 appup upgrades from 2.0.0 and from 1.1.0.
%% @end
%%%-------------------------------------------------------------------

-module(appup_SUITE).

-export([
    all/0,
    appup_upgrades_from_2_0_0_and_1_1_0/1,
    code_change_fills_wrap_defaults/1,
    code_change_takes_provider_from_env/1
]).

all() ->
    [
        appup_upgrades_from_2_0_0_and_1_1_0,
        code_change_fills_wrap_defaults,
        code_change_takes_provider_from_env
    ].

appup_upgrades_from_2_0_0_and_1_1_0(_Config) ->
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
    "2.1.0" = Vsn,
    {_, From200} = lists:keyfind("2.0.0", 1, Up),
    true = lists:member({update, sql_stream_store_crypto_store, {advanced, []}}, From200),
    true = lists:member({load_module, sql_stream_store_crypto_local_key}, From200),
    {_, From110} = lists:keyfind("1.1.0", 1, Up),
    true = lists:member({update, sql_stream_store_crypto_store, {advanced, []}}, From110),
    true = lists:member({add_module, sql_stream_store_crypto_wrap}, From110),
    {_, _} = lists:keyfind("2.0.0", 1, Down),
    {_, _} = lists:keyfind("1.1.0", 1, Down).

code_change_fills_wrap_defaults(_Config) ->
    ok = application:unset_env(sql_stream_store_crypto, key_provider),
    Old = old_state(),
    {ok, New} = sql_stream_store_crypto_store:code_change("1.1.0", Old, []),
    undefined = maps:get(key_provider, New),
    undefined = maps:get(group_for, New),
    true = is_map(maps:get(binds, New)),
    %% A relup cannot invent a master key. New writes stay refused
    %% until the process is restarted with a provider, unless the
    %% application environment already holds one.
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
