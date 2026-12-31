%%%-------------------------------------------------------------------
%% @doc The 1.2.0 appup names the store callback and upgrades its state.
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
    Ebin = filename:dirname(code:which(sql_stream_store_crypto)),
    Candidates = [
        filename:join(Ebin, "sql_stream_store_crypto.appup"),
        filename:join([Ebin, "..", "..", "..", "..", "apps", "sql_stream_store_crypto", "src", "sql_stream_store_crypto.appup"]),
        "/workspace/apps/sql_stream_store_crypto/src/sql_stream_store_crypto.appup"
    ],
    File = hd([P || P <- Candidates, filelib:is_file(P)]),
    {ok, [{Vsn, Up, Down}]} = file:consult(File),
    "1.2.0" = Vsn,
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
    true = is_map(maps:get(binds, New)).
