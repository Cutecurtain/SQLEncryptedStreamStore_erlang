%%%-------------------------------------------------------------------
%% @doc Status and crash reports must not contain master key bytes.
%% The crash is a real exception inside the process. The test waits
%% for the DOWN message and for the logger handler.
%% @end
%%%-------------------------------------------------------------------

-module(crash_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

-export([
    all/0,
    init_per_testcase/2,
    end_per_testcase/2,
    status_hides_master_key/1,
    crash_report_hides_master_key/1,
    log/2
]).

-define(MASTER, <<"MASTER-KEY-LEAK-TEST-BYTES-32!!!">>).

all() ->
    [
        status_hides_master_key,
        crash_report_hides_master_key
    ].

init_per_testcase(_Name, Config) ->
    true = byte_size(?MASTER) =:= 32,
    {ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
        kid => <<"local-1">>,
        key => ?MASTER
    }),
    {ok, Inner} = sql_stream_store_crypto_fake:start(),
    {ok, Keys} = sql_stream_store_crypto_keys_memory:start_link(),
    {ok, Store} = sql_stream_store_crypto:start_link(Inner, #{
        keys => Keys,
        key_provider => Provider
    }),
    [
        {inner, Inner},
        {keys, Keys},
        {store, Store},
        {provider, Provider}
        | Config
    ].

end_per_testcase(_Name, Config) ->
    case ?config(store, Config) of
        undefined ->
            ok;
        Store ->
            _ = sql_stream_store:dispose(Store),
            ok
    end,
    case ?config(provider, Config) of
        {provider, _, Pid} when is_pid(Pid) ->
            try sql_stream_store_crypto_local_key:stop(Pid) of
                _ -> ok
            catch
                exit:_ -> ok
            end;
        _ ->
            ok
    end,
    stop(?config(inner, Config)),
    ok.

status_hides_master_key(Config) ->
    {store, _, StorePid} = ?config(store, Config),
    {provider, _, KeyPid} = ?config(provider, Config),
    StoreStatus = lists:flatten(io_lib:format("~p", [sys:get_status(StorePid)])),
    KeyStatus = lists:flatten(io_lib:format("~p", [sys:get_status(KeyPid)])),
    nomatch = string:find(StoreStatus, binary_to_list(?MASTER)),
    nomatch = string:find(KeyStatus, binary_to_list(?MASTER)),
    nomatch = binary:match(iolist_to_binary(StoreStatus), ?MASTER),
    nomatch = binary:match(iolist_to_binary(KeyStatus), ?MASTER).

crash_report_hides_master_key(Config) ->
    {store, _, StorePid} = ?config(store, Config),
    {provider, _, KeyPid} = ?config(provider, Config),
    Handler = crash_suite_handler,
    ok = logger:add_handler(Handler, ?MODULE, #{
        level => error,
        config => self()
    }),
    %% The store and the provider are linked to this process. Trap the
    %% exit so the real crash does not kill the test.
    OldTrap = process_flag(trap_exit, true),
    StoreRef = erlang:monitor(process, StorePid),
    KeyRef = erlang:monitor(process, KeyPid),
    try
        %% handle_info reads notifier_ref. Removing that key and then
        %% delivering a DOWN makes the store process raise for real.
        %% This is not exit(Pid, kill).
        _ = sys:replace_state(StorePid, fun(State) ->
            maps:remove(notifier_ref, State)
        end),
        StorePid ! {'DOWN', make_ref(), process, self(), crash_for_status},
        StoreReason = wait_down(StoreRef, StorePid),
        true = StoreReason =/= killed,
        StoreReport = wait_report_containing("notifier_ref"),
        assert_no_master(StoreReport),
        %% unwrap calls keys/1, which requires previous. Removing that
        %% key and unwrapping a real blob makes the provider raise.
        %% The master bytes stay in the process state until the crash.
        %% This is not exit(Pid, kill).
        {ok, Blob} = gen_server:call(KeyPid, {wrap, <<0:256>>, <<"aad">>}, 5000),
        _ = sys:replace_state(KeyPid, fun(State) ->
            maps:remove(previous, State)
        end),
        try
            gen_server:call(KeyPid, {unwrap, Blob, <<"aad">>}, 5000)
        catch
            exit:_ ->
                ok
        end,
        KeyReason = wait_down(KeyRef, KeyPid),
        true = KeyReason =/= killed,
        KeyReport = wait_report_containing("function_clause"),
        assert_no_master(KeyReport)
    after
        process_flag(trap_exit, OldTrap),
        _ = logger:remove_handler(Handler),
        erlang:demonitor(StoreRef, [flush]),
        erlang:demonitor(KeyRef, [flush]),
        flush_exits()
    end.

log(LogEvent, #{config := Pid}) ->
    Pid ! {crash_report, LogEvent},
    ok.

wait_down(Ref, Pid) ->
    receive
        {'DOWN', Ref, process, Pid, Reason} ->
            Reason
    after 5000 ->
        ct:fail(crash_down_timeout)
    end.

wait_report_containing(Needle) ->
    wait_report_containing(Needle, []).

wait_report_containing(Needle, Acc) ->
    receive
        {crash_report, Report} ->
            Text = lists:flatten(io_lib:format("~p", [Report])),
            case string:find(Text, Needle) of
                nomatch ->
                    wait_report_containing(Needle, [Report | Acc]);
                _ ->
                    [Report | Acc]
            end
    after 5000 ->
        ct:fail({crash_report_timeout, Needle, Acc})
    end.

assert_no_master(Reports) ->
    Text = lists:flatten(io_lib:format("~p", [Reports])),
    nomatch = string:find(Text, binary_to_list(?MASTER)),
    nomatch = binary:match(iolist_to_binary(Text), ?MASTER).

flush_exits() ->
    receive
        {'EXIT', _, _} ->
            flush_exits()
    after 0 ->
        ok
    end.

stop({store, _Mod, Pid}) ->
    try gen_server:stop(Pid) of
        _ -> ok
    catch
        exit:_ -> ok
    end;
stop(_) ->
    ok.
