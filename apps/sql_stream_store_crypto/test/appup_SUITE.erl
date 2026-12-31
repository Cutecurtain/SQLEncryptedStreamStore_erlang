%%%-------------------------------------------------------------------
%% @doc The 2.0.0 appup names the store callback and upgrades its state.
%% @end
%%%-------------------------------------------------------------------

-module(appup_SUITE).

-export([
    all/0,
    appup_upgrades_from_1_1_0/1,
    code_change_fills_wrap_defaults/1
]).

all() ->
    [
        appup_upgrades_from_1_1_0,
        code_change_fills_wrap_defaults
    ].

appup_upgrades_from_1_1_0(_Config) ->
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
    "2.0.0" = Vsn,
    [{"1.1.0", Instructions}] = Up,
    true = lists:member({update, sql_stream_store_crypto_store, {advanced, []}}, Instructions),
    true = lists:member({add_module, sql_stream_store_crypto_wrap}, Instructions),
    [{"1.1.0", _}] = Down.

code_change_fills_wrap_defaults(_Config) ->
    Old = #{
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
    },
    {ok, New} = sql_stream_store_crypto_store:code_change("1.1.0", Old, []),
    undefined = maps:get(key_provider, New),
    undefined = maps:get(group_for, New),
    true = is_map(maps:get(binds, New)),
    %% A relup cannot invent a master key. New writes stay refused
    %% until the process is restarted with a provider.
    {error, key_provider_required} =
        sql_stream_store_crypto_keys:get_or_create(
            {keys, sql_stream_store_crypto_keys_memory, ets:new(upgrade_keys, [set])},
            <<"s">>,
            #{provider => maps:get(key_provider, New)}
        ).
