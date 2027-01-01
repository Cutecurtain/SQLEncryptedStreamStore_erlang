%%%-------------------------------------------------------------------
%% @doc Status and crash reports must not contain master key bytes.
%% Each crash is a real callback error. The test waits for the DOWN
%% message and for the logger handler. Common Test's timetrap is the
%% only time limit.
%% @end
%%%-------------------------------------------------------------------

-module(crash_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

-export([
    suite/0,
    all/0,
    init_per_testcase/2,
    end_per_testcase/2,
    status_hides_master_key/1,
    crash_report_hides_master_key/1,
    log/2
]).

-define(MASTER, <<"MASTER-KEY-LEAK-TEST-BYTES-32!!!">>).

suite() ->
    [{timetrap, {seconds, 30}}].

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
        %% delivering a DOWN makes the store callback raise.
        _ = sys:replace_state(StorePid, fun(State) ->
            maps:remove(notifier_ref, State)
        end),
        StorePid ! {'DOWN', make_ref(), process, self(), crash_for_status},
        StoreReason = wait_down(StoreRef, StorePid),
        true = StoreReason =/= killed,
        StoreReport = wait_crash_report(StorePid),
        true = report_mentions(StoreReport, "notifier_ref"),
        assert_no_master(StoreReport),
        %% unwrap calls keys/1, which requires previous. Removing that
        %% key and unwrapping a real blob makes the provider callback
        %% raise. The master bytes stay in the process until the crash.
        {ok, Blob} = gen_server:call(KeyPid, {wrap, <<0:256>>, <<"aad">>}),
        _ = sys:replace_state(KeyPid, fun(State) ->
            maps:remove(previous, State)
        end),
        try
            gen_server:call(KeyPid, {unwrap, Blob, <<"aad">>})
        catch
            exit:_ ->
                ok
        end,
        KeyReason = wait_down(KeyRef, KeyPid),
        true = KeyReason =/= killed,
        KeyReport = wait_crash_report(KeyPid),
        true = report_mentions(KeyReport, "function_clause")
            orelse report_mentions(KeyReport, "{badkey,previous}")
            orelse report_mentions(KeyReport, "previous"),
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
    end.

wait_crash_report(Pid) ->
    receive
        {crash_report, Report} ->
            case crash_report_for(Pid, Report) of
                true ->
                    Report;
                false ->
                    wait_crash_report(Pid)
            end
    end.

crash_report_for(Pid, #{meta := Meta} = Report) ->
    maps:get(pid, Meta, undefined) =:= Pid andalso is_crash_report(Report);
crash_report_for(Pid, Report) ->
    report_mentions(Report, pid_to_list(Pid)).

is_crash_report(#{meta := #{error_logger := #{tag := crash_report}}}) ->
    true;
is_crash_report(#{msg := {report, #{label := {proc_lib, crash}}}}) ->
    true;
is_crash_report(Report) ->
    report_mentions(Report, "crasher")
        orelse report_mentions(Report, "crash_report").

report_mentions(Report, Needle) when is_list(Needle) ->
    Text = lists:flatten(io_lib:format("~p", [Report])),
    string:find(Text, Needle) =/= nomatch.

assert_no_master(Report) ->
    Text = lists:flatten(io_lib:format("~p", [Report])),
    true = Text =/= [],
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
