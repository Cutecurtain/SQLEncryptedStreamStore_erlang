%%%-------------------------------------------------------------------
%% @doc One-function fake store. Messages stay inspectable. It does not
%% encrypt. `subscribe_to_*` fails so a wrapper that delegates is obvious.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_fake).

-behaviour(gen_server).
-behaviour(sql_stream_store).

-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

-export([
    start/0,
    tamper_json_data/4,
    append_to_stream/4,
    delete_stream/3,
    delete_message/3,
    set_stream_metadata/6,
    read_stream_forwards/5,
    read_stream_backwards/5,
    read_all_forwards/4,
    read_all_backwards/4,
    read_head_position/1,
    read_stream_head_position/2,
    read_stream_head_version/2,
    get_stream_metadata/2,
    list_streams/3,
    list_streams/4,
    subscribe_to_stream/7,
    subscribe_to_all/6,
    dispose/1
]).

-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2, code_change/3]).

-define(TIMEOUT, 5000).

-spec start() -> {ok, sql_stream_store:store()}.
start() ->
    {ok, Pid} = gen_server:start_link(?MODULE, [], []),
    {ok, sql_stream_store:store(?MODULE, Pid)}.

-spec tamper_json_data(sql_stream_store:store(), binary(), binary(), binary()) -> ok | {error, term()}.
tamper_json_data({store, ?MODULE, Pid}, StreamId, MessageId, Data) ->
    gen_server:call(Pid, {tamper, StreamId, MessageId, Data}, ?TIMEOUT).

append_to_stream(Pid, StreamId, Expected, Messages) ->
    gen_server:call(Pid, {append, StreamId, Expected, Messages}, ?TIMEOUT).

delete_stream(Pid, StreamId, Expected) ->
    gen_server:call(Pid, {delete_stream, StreamId, Expected}, ?TIMEOUT).

delete_message(Pid, StreamId, MessageId) ->
    gen_server:call(Pid, {delete_message, StreamId, MessageId}, ?TIMEOUT).

set_stream_metadata(Pid, StreamId, Expected, MaxAge, MaxCount, MetaJson) ->
    gen_server:call(Pid, {set_metadata, StreamId, Expected, MaxAge, MaxCount, MetaJson}, ?TIMEOUT).

read_stream_forwards(Pid, StreamId, From, Max, Prefetch) ->
    gen_server:call(Pid, {read_stream, forward, StreamId, From, Max, Prefetch}, ?TIMEOUT).

read_stream_backwards(Pid, StreamId, From, Max, Prefetch) ->
    gen_server:call(Pid, {read_stream, backward, StreamId, From, Max, Prefetch}, ?TIMEOUT).

read_all_forwards(Pid, From, Max, Prefetch) ->
    gen_server:call(Pid, {read_all, forward, From, Max, Prefetch}, ?TIMEOUT).

read_all_backwards(Pid, From, Max, Prefetch) ->
    gen_server:call(Pid, {read_all, backward, From, Max, Prefetch}, ?TIMEOUT).

read_head_position(Pid) ->
    gen_server:call(Pid, read_head_position, ?TIMEOUT).

read_stream_head_position(Pid, StreamId) ->
    gen_server:call(Pid, {read_stream_head_position, StreamId}, ?TIMEOUT).

read_stream_head_version(Pid, StreamId) ->
    gen_server:call(Pid, {read_stream_head_version, StreamId}, ?TIMEOUT).

get_stream_metadata(Pid, StreamId) ->
    gen_server:call(Pid, {get_stream_metadata, StreamId}, ?TIMEOUT).

list_streams(Pid, Max, Token) ->
    gen_server:call(Pid, {list_streams, anything, Max, Token}, ?TIMEOUT).

list_streams(Pid, Pattern, Max, Token) ->
    gen_server:call(Pid, {list_streams, Pattern, Max, Token}, ?TIMEOUT).

subscribe_to_stream(_Pid, _StreamId, _After, _Recv, _Drop, _CaughtUp, _Prefetch) ->
    {error, inner_subscribe}.

subscribe_to_all(_Pid, _After, _Recv, _Drop, _CaughtUp, _Prefetch) ->
    {error, inner_subscribe}.

dispose(Pid) ->
    case is_pid(Pid) andalso is_process_alive(Pid) of
        true ->
            try gen_server:call(Pid, dispose, ?TIMEOUT) of
                ok -> ok
            catch
                exit:{noproc, _} -> ok
            end;
        false ->
            ok
    end.

init([]) ->
    {ok, #{streams => #{}, next_position => 0, metadata => #{}, disposed => false}}.

handle_call(_Request, _From, #{disposed := true} = State) ->
    {reply, {error, disposed}, State};
handle_call(dispose, _From, State) ->
    {reply, ok, State#{disposed => true}};
handle_call({append, StreamId, Expected, Messages}, _From, State) ->
    {Reply, State1} = append(State, StreamId, Expected, Messages),
    {reply, Reply, State1};
handle_call({delete_stream, StreamId, Expected}, _From, State) ->
    {Reply, State1} = delete_stream_do(State, StreamId, Expected),
    {reply, Reply, State1};
handle_call({delete_message, StreamId, MessageId}, _From, State) ->
    {Reply, State1} = delete_message_do(State, StreamId, MessageId),
    {reply, Reply, State1};
handle_call({set_metadata, StreamId, Expected, MaxAge, MaxCount, MetaJson}, _From, State) ->
    {Reply, State1} = set_metadata(State, StreamId, Expected, MaxAge, MaxCount, MetaJson),
    {reply, Reply, State1};
handle_call({read_stream, Direction, StreamId, From, Max, Prefetch}, _From, State) ->
    {reply, read_stream(State, Direction, StreamId, From, Max, Prefetch), State};
handle_call({read_all, Direction, From, Max, Prefetch}, _From, State) ->
    {reply, read_all(State, Direction, From, Max, Prefetch), State};
handle_call(read_head_position, _From, State) ->
    {reply, {ok, head_position(State)}, State};
handle_call({read_stream_head_position, StreamId}, _From, State) ->
    {reply, {ok, stream_head_position(State, StreamId)}, State};
handle_call({read_stream_head_version, StreamId}, _From, State) ->
    {reply, {ok, stream_head_version(State, StreamId)}, State};
handle_call({get_stream_metadata, StreamId}, _From, State) ->
    {reply, {ok, metadata_of(State, StreamId)}, State};
handle_call({list_streams, _Pattern, Max, _Token}, _From, State) ->
    {reply, {ok, list_page(State, Max)}, State};
handle_call({get_json_data, StreamId, MessageId}, _From, State) ->
    {reply, {ok, lookup_json(State, StreamId, MessageId)}, State};
handle_call({tamper, StreamId, MessageId, Data}, _From, State) ->
    {Reply, State1} = tamper(State, StreamId, MessageId, Data),
    {reply, Reply, State1};
handle_call(_Request, _From, State) ->
    {reply, {error, unknown}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

code_change(_Old, State, _Extra) ->
    {ok, State}.

append(State, StreamId, Expected, Messages) ->
    Stored = stored(State, StreamId),
    Current = stream_head_version(State, StreamId),
    case expected_ok(Expected, Current, Stored) of
        false ->
            {{error, wrong_expected_version}, State};
        true ->
            {Added, Position} = assign(Messages, StreamId, Current + 1, maps:get(next_position, State)),
            Streams = maps:put(StreamId, Stored ++ Added, maps:get(streams, State)),
            Result = case Added of
                [] ->
                    #append_result{current_version = Current, current_position = head_position(State)};
                _ ->
                    Last = lists:last(Added),
                    #append_result{
                        current_version = Last#stream_message.stream_version,
                        current_position = Last#stream_message.position
                    }
            end,
            {{ok, Result}, State#{streams => Streams, next_position => Position}}
    end.

expected_ok(?EXPECTED_VERSION_ANY, _Current, _Stored) ->
    true;
expected_ok(?EXPECTED_VERSION_NO_STREAM, _Current, []) ->
    true;
expected_ok(?EXPECTED_VERSION_NO_STREAM, _Current, _Stored) ->
    false;
expected_ok(?EXPECTED_VERSION_EMPTY_STREAM, ?STREAM_VERSION_END, _Stored) ->
    true;
expected_ok(Expected, Current, _Stored) when is_integer(Expected), Expected >= 0 ->
    Expected =:= Current;
expected_ok(_Expected, _Current, _Stored) ->
    false.

assign([], _StreamId, _Version, Position) ->
    {[], Position};
assign([#new_stream_message{} = New | Rest], StreamId, Version, Position) ->
    Message = #stream_message{
        stream_id = StreamId,
        message_id = New#new_stream_message.message_id,
        stream_version = Version,
        position = Position,
        created_utc = 0,
        type = New#new_stream_message.type,
        json_metadata = New#new_stream_message.json_metadata,
        json_data = New#new_stream_message.json_data
    },
    {RestAdded, Next} = assign(Rest, StreamId, Version + 1, Position + 1),
    {[Message | RestAdded], Next}.

delete_stream_do(State, StreamId, Expected) ->
    Stored = stored(State, StreamId),
    Current = stream_head_version(State, StreamId),
    case expected_ok(Expected, Current, Stored) of
        false ->
            {{error, wrong_expected_version}, State};
        true ->
            Streams = maps:remove(StreamId, maps:get(streams, State)),
            {ok, State#{streams => Streams}}
    end.

delete_message_do(State, StreamId, MessageId) ->
    Stored = stored(State, StreamId),
    Kept = [M || #stream_message{message_id = Id} = M <- Stored, Id =/= MessageId],
    Streams = maps:put(StreamId, Kept, maps:get(streams, State)),
    {ok, State#{streams => Streams}}.

set_metadata(State, StreamId, Expected, MaxAge, MaxCount, MetaJson) ->
    Body = sql_stream_store_metadata:json(StreamId, MaxAge, MaxCount, MetaJson),
    MetaStream = <<"$$", StreamId/binary>>,
    MessageId = sql_stream_store_metadata:message_id(MetaStream, Expected, Body),
    New = #new_stream_message{
        message_id = MessageId,
        type = ?STREAM_METADATA_TYPE,
        json_data = Body,
        json_metadata = undefined
    },
    {Reply, State1} = append(State, MetaStream, ?EXPECTED_VERSION_ANY, [New]),
    Meta = #stream_metadata{
        stream_id = StreamId,
        metadata_stream_version = 0,
        max_age = MaxAge,
        max_count = MaxCount,
        metadata_json = MetaJson
    },
    Result = case Reply of
        {ok, #append_result{current_version = Version}} ->
            {ok, #set_stream_metadata_result{current_version = Version}};
        {error, _} = Error ->
            Error
    end,
    {Result, State1#{metadata => maps:put(StreamId, Meta, maps:get(metadata, State1))}}.

read_stream(State, Direction, StreamId, From, Max, Prefetch) ->
    case maps:find(StreamId, maps:get(streams, State)) of
        error ->
            {ok, not_found_page(StreamId, From, Direction)};
        {ok, Stored} ->
            Taken = take(Stored, Direction, From, Max),
            IsEnd = length(eligible(Stored, Direction, From)) =< Max,
            Next = next_version(Direction, From, Taken),
            Pid = self(),
            Messages = [present(Pid, StreamId, Message, Prefetch) || Message <- Taken],
            {ok, #read_stream_page{
                stream_id = StreamId,
                status = success,
                from_stream_version = From,
                next_stream_version = Next,
                last_stream_version = stream_head_version(State, StreamId),
                last_stream_position = stream_head_position(State, StreamId),
                direction = Direction,
                is_end = IsEnd,
                messages = Messages,
                read_next = stream_next(Pid, StreamId, Next, Max, Prefetch, Direction)
            }}
    end.

not_found_page(StreamId, From, Direction) ->
    #read_stream_page{
        stream_id = StreamId,
        status = stream_not_found,
        from_stream_version = From,
        next_stream_version = ?STREAM_VERSION_END,
        last_stream_version = ?STREAM_VERSION_END,
        last_stream_position = ?POSITION_END,
        direction = Direction,
        is_end = true,
        messages = [],
        read_next = fun() -> {ok, not_found_page(StreamId, From, Direction)} end
    }.

read_all(State, Direction, From, Max, Prefetch) ->
    All = lists:sort(fun by_position/2, lists:flatten(maps:values(maps:get(streams, State)))),
    Eligible = eligible_all(All, Direction, From),
    Taken = lists:sublist(Eligible, Max),
    IsEnd = length(Eligible) =< Max,
    Next = next_position(Direction, From, Taken),
    Pid = self(),
    Messages = [present(Pid, M#stream_message.stream_id, M, Prefetch) || M <- Taken],
    {ok, #read_all_page{
        from_position = From,
        next_position = Next,
        is_end = IsEnd,
        direction = Direction,
        messages = Messages,
        read_next = all_next(Pid, Next, Max, Prefetch, Direction)
    }}.

take(Stored, forward, From, Max) ->
    lists:sublist(eligible(Stored, forward, From), Max);
take(Stored, backward, From, Max) ->
    lists:sublist(lists:reverse(eligible(Stored, backward, From)), Max).

eligible(Stored, forward, From) ->
    [M || #stream_message{stream_version = V} = M <- Stored, V >= From];
eligible(Stored, backward, ?STREAM_VERSION_END) ->
    Stored;
eligible(Stored, backward, From) ->
    [M || #stream_message{stream_version = V} = M <- Stored, V =< From].

eligible_all(All, forward, From) ->
    [M || #stream_message{position = P} = M <- All, P >= From];
eligible_all(All, backward, ?POSITION_END) ->
    lists:reverse(All);
eligible_all(All, backward, From) ->
    lists:reverse([M || #stream_message{position = P} = M <- All, P =< From]).

next_version(_Direction, From, []) ->
    From;
next_version(forward, _From, Taken) ->
    (lists:last(Taken))#stream_message.stream_version + 1;
next_version(backward, _From, Taken) ->
    (lists:last(Taken))#stream_message.stream_version - 1.

next_position(_Direction, From, []) ->
    From;
next_position(forward, _From, Taken) ->
    (lists:last(Taken))#stream_message.position + 1;
next_position(backward, _From, Taken) ->
    (lists:last(Taken))#stream_message.position - 1.

present(_Pid, _StreamId, Message, true) ->
    Message#stream_message{get_json_data = undefined};
present(Pid, StreamId, #stream_message{message_id = MessageId} = Message, false) ->
    Message#stream_message{
        json_data = undefined,
        get_json_data = fun() ->
            gen_server:call(Pid, {get_json_data, StreamId, MessageId}, ?TIMEOUT)
        end
    }.

stream_next(Pid, StreamId, Next, Max, Prefetch, forward) ->
    fun() ->
        sql_stream_store:read_stream_forwards(
            sql_stream_store:store(?MODULE, Pid),
            StreamId,
            Next,
            Max,
            Prefetch
        )
    end;
stream_next(Pid, StreamId, Next, Max, Prefetch, backward) ->
    fun() ->
        sql_stream_store:read_stream_backwards(
            sql_stream_store:store(?MODULE, Pid),
            StreamId,
            Next,
            Max,
            Prefetch
        )
    end.

all_next(Pid, Next, Max, Prefetch, forward) ->
    fun() ->
        sql_stream_store:read_all_forwards(sql_stream_store:store(?MODULE, Pid), Next, Max, Prefetch)
    end;
all_next(Pid, Next, Max, Prefetch, backward) ->
    fun() ->
        sql_stream_store:read_all_backwards(sql_stream_store:store(?MODULE, Pid), Next, Max, Prefetch)
    end.

by_position(#stream_message{position = A}, #stream_message{position = B}) ->
    A =< B.

lookup_json(State, StreamId, MessageId) ->
    case find_message(State, StreamId, MessageId) of
        {ok, #stream_message{json_data = Data}} ->
            Data;
        error ->
            undefined
    end.

tamper(State, StreamId, MessageId, Data) ->
    Stored = stored(State, StreamId),
    case lists:keyfind(MessageId, #stream_message.message_id, Stored) of
        false ->
            {{error, not_found}, State};
        Message ->
            Updated = Message#stream_message{json_data = Data},
            Replaced = lists:keyreplace(MessageId, #stream_message.message_id, Stored, Updated),
            Streams = maps:put(StreamId, Replaced, maps:get(streams, State)),
            {ok, State#{streams => Streams}}
    end.

stored(State, StreamId) ->
    maps:get(StreamId, maps:get(streams, State), []).

head_position(#{streams := Streams}) ->
    Positions = [M#stream_message.position || M <- lists:flatten(maps:values(Streams))],
    case Positions of
        [] ->
            ?EMPTY_HEAD;
        _ ->
            lists:max(Positions)
    end.

stream_head_position(State, StreamId) ->
    case stored(State, StreamId) of
        [] ->
            ?POSITION_END;
        Stored ->
            lists:max([M#stream_message.position || M <- Stored])
    end.

stream_head_version(State, StreamId) ->
    case stored(State, StreamId) of
        [] ->
            ?STREAM_VERSION_END;
        Stored ->
            lists:max([M#stream_message.stream_version || M <- Stored])
    end.

metadata_of(State, StreamId) ->
    maps:get(StreamId, maps:get(metadata, State), #stream_metadata{
        stream_id = StreamId,
        metadata_stream_version = ?STREAM_VERSION_END,
        max_age = undefined,
        max_count = undefined,
        metadata_json = undefined
    }).

list_page(State, Max) ->
    Ids = lists:sort([
        Id
     || Id <- maps:keys(maps:get(streams, State)),
        not is_system_stream(Id)
    ]),
    #list_streams_page{
        stream_ids = lists:sublist(Ids, Max),
        continuation_token = undefined,
        next = fun() -> {ok, empty_list_page()} end
    }.

empty_list_page() ->
    #list_streams_page{
        stream_ids = [],
        continuation_token = undefined,
        next = fun() -> {ok, empty_list_page()} end
    }.

is_system_stream(<<"$deleted">>) ->
    true;
is_system_stream(<<"$$", _/binary>>) ->
    true;
is_system_stream(_) ->
    false.

find_message(State, StreamId, MessageId) ->
    case lists:keyfind(MessageId, #stream_message.message_id, stored(State, StreamId)) of
        false ->
            error;
        Message ->
            {ok, Message}
    end.
