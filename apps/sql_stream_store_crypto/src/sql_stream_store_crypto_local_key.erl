%%%-------------------------------------------------------------------
%% @doc Local key provider. Master key bytes stay in this process.
%%
%% `start_link/1` returns `{provider, Module, Pid}`. The pid is what
%% the wrapper stores. Key bytes sit behind funs, so a stacktrace does
%% not print them. `sys:get_status` and crash reports also go through
%% `format_status/1`.
%%
%% A 2.0.0 provider tuple whose state is still a map keeps working
%% until that wrapper is restarted. New starts use a process.
%%
%% The caller starts this process and owns it. The crypto application
%% supervisor does not. Monitor the pid if the caller must notice that
%% the provider died. `stop/1` stops it. A bad start returns
%% `{error, bad_options}` and does not include the key bytes.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_local_key).

-behaviour(gen_server).
-behaviour(sql_stream_store_crypto_key_provider).

-export([
    start_link/1,
    stop/1,
    wrap/3,
    unwrap/3,
    current_kid/1
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2,
    code_change/3,
    format_status/1
]).

-spec start_link(map()) ->
    {ok, sql_stream_store_crypto_key_provider:provider()} | {error, term()}.
start_link(#{kid := Kid, key := Key} = Opts)
    when is_binary(Kid), is_binary(Key), byte_size(Key) =:= 32 ->
    case previous(maps:get(previous, Opts, [])) of
        {ok, Prev} ->
            case gen_server:start_link(?MODULE, seal(Kid, Key, Prev), []) of
                {ok, Pid} ->
                    {ok, {provider, ?MODULE, Pid}};
                {error, _} = Error ->
                    Error
            end;
        {error, _} = Error ->
            Error
    end;
start_link(_Opts) ->
    {error, bad_options}.

-spec stop(pid()) -> ok.
stop(Pid) when is_pid(Pid) ->
    gen_server:stop(Pid).

-spec wrap(pid() | map(), binary(), binary()) -> {ok, binary()} | {error, term()}.
wrap(Pid, Plain, Aad) when is_pid(Pid), is_binary(Plain), is_binary(Aad) ->
    gen_server:call(Pid, {wrap, Plain, Aad}, 30000);
wrap(#{kid := Kid, key := Key}, Plain, Aad)
    when is_binary(Key), is_binary(Plain), byte_size(Plain) =:= 32, is_binary(Aad) ->
    sql_stream_store_crypto_wrap:encode(Key, Plain, Aad, Kid, undefined);
wrap(_State, _Plain, _Aad) ->
    {error, badarg}.

-spec unwrap(pid() | map(), binary(), binary()) -> {ok, binary()} | {error, term()}.
unwrap(Pid, Blob, Aad) when is_pid(Pid), is_binary(Blob), is_binary(Aad) ->
    gen_server:call(Pid, {unwrap, Blob, Aad}, 30000);
unwrap(State, Blob, Aad) when is_map(State), is_binary(Blob), is_binary(Aad) ->
    unwrap_map(State, Blob, Aad);
unwrap(_State, _Blob, _Aad) ->
    {error, badarg}.

-spec current_kid(pid() | map()) -> binary().
current_kid(Pid) when is_pid(Pid) ->
    gen_server:call(Pid, current_kid, 30000);
current_kid(#{kid := Kid}) ->
    Kid.

init(State) ->
    {ok, State}.

handle_call({wrap, Plain, Aad}, _From, #{kid := Kid, key := KeyFun} = State) ->
    Key = KeyFun(),
    {reply, sql_stream_store_crypto_wrap:encode(Key, Plain, Aad, Kid, undefined), State};
handle_call({unwrap, Blob, Aad}, _From, State) ->
    {reply, unwrap_map(State, Blob, Aad), State};
handle_call(current_kid, _From, #{kid := Kid} = State) ->
    {reply, Kid, State};
handle_call(_Request, _From, State) ->
    {reply, {error, bad_request}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

code_change(_Old, #{kid := Kid, key := Key, previous := Prev}, _Extra)
    when is_binary(Key) ->
    {ok, seal(Kid, Key, Prev)};
code_change(_Old, State, _Extra) ->
    {ok, State}.

format_status(Status) ->
    maps:map(
        fun
            (state, State) ->
                mask_state(State);
            (_Key, Value) ->
                Value
        end,
        Status
    ).

mask_state(State) when is_map(State) ->
    State#{
        key => masked,
        previous => masked
    };
mask_state(_State) ->
    masked.

seal(Kid, Key, Prev) ->
    #{
        kid => Kid,
        key => fun() -> Key end,
        previous => fun() -> Prev end
    }.

unwrap_map(State, Blob, Aad) ->
    case sql_stream_store_crypto_wrap:decode(Blob) of
        {ok, Parts} ->
            open_with(keys(State), Parts, Aad);
        {error, _} = Error ->
            Error
    end.

previous(List) when is_list(List) ->
    previous(List, []);
previous(_) ->
    {error, {bad_options, previous}}.

previous([], Acc) ->
    {ok, lists:reverse(Acc)};
previous([{Kid, Key} | Rest], Acc)
    when is_binary(Kid), is_binary(Key), byte_size(Key) =:= 32 ->
    previous(Rest, [{Kid, Key} | Acc]);
previous([_Other | _], _Acc) ->
    {error, {bad_options, previous}}.

keys(#{kid := Kid, key := KeyFun, previous := PrevFun})
    when is_function(KeyFun, 0), is_function(PrevFun, 0) ->
    [{Kid, KeyFun()} | PrevFun()];
keys(#{kid := Kid, key := Key, previous := Prev})
    when is_binary(Key), is_list(Prev) ->
    [{Kid, Key} | Prev].

open_with([], _Parts, _Aad) ->
    {error, decrypt_failed};
open_with([{_Kid, Key} | Rest], #{nonce := Nonce, cipher := Cipher, tag := Tag} = Parts, Aad) ->
    try crypto:crypto_one_time_aead(aes_256_gcm, Key, Nonce, Cipher, Aad, Tag, false) of
        Plain when is_binary(Plain), byte_size(Plain) =:= 32 ->
            {ok, Plain};
        _ ->
            open_with(Rest, Parts, Aad)
    catch
        _:_ ->
            open_with(Rest, Parts, Aad)
    end.
