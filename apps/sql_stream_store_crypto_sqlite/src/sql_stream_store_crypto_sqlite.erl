%%%-------------------------------------------------------------------
%% @doc SQLite key adapter.
%%
%% One connection, owned by this process. The store keeps its own.
%% Two processes on one `esqlite` connection is undefined. This module
%% does not encrypt, does not call `sql_stream_store`, and does not
%% return `shredded`.
%%
%% Statement text comes from the machine. It is not stored here.
%% `start_link/1` returns a map with `app` so the machine can load
%% `priv/stream_encryption_keys.sql`. The connection stays in this
%% process. The machine must not `maps:get` a bare pid.
%% `?1` is a numbered parameter. The same number is bound once, so a
%% statement that mentions `?1` three times still sees one value.
%% `{bytes, Bin}` is bound as a blob. A raw binary would be text, and
%% a list cell will not decrypt, so rows are normalized before return.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_sqlite).

-behaviour(application).
-behaviour(gen_server).
-behaviour(sql_stream_store_crypto_keys).

-export([
    start/2,
    stop/1,
    start_link/1,
    start/1,
    exec/3,
    exec_script/2
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2,
    code_change/3
]).

-define(CALL_TIMEOUT, infinity).
%% Primary result code. Extended codes keep this in the low 8 bits.
-define(SQLITE_CONSTRAINT, 19).

start(_StartType, _StartArgs) ->
    sql_stream_store_crypto_sqlite_sup:start_link().

stop(_State) ->
    ok.

%% The pool owns the process. The map still carries `app` and `pid`.
-spec start_link(#{file := binary() | string()}) ->
    {ok, {keys, module(), map()}} | {error, term()}.
start_link(#{file := File} = Opts) when is_binary(File); is_list(File) ->
    case sql_stream_store_lifecycle:start_linked(
        ?MODULE,
        sql_stream_store_crypto_sqlite_pool,
        [Opts]
    ) of
        {ok, Pid} ->
            {ok, {keys, ?MODULE, #{app => ?MODULE, pid => Pid}}};
        {error, _} = Error ->
            Error
    end;
start_link(Opts) ->
    {error, {bad_options, Opts}}.

%% Supervisor child. Returns `{ok, Pid}`.
-spec start(#{file := binary() | string()}) -> {ok, pid()} | {error, term()}.
start(#{file := File}) when is_binary(File); is_list(File) ->
    gen_server:start_link(?MODULE, #{file => File}, []);
start(Opts) ->
    {error, {bad_options, Opts}}.

-spec exec(map() | pid(), binary(), [sql_stream_store_crypto_keys:param()]) ->
    {ok, sql_stream_store_crypto_keys:rows()} |
    {ok, non_neg_integer()} |
    duplicate |
    {error, term()}.
exec(#{pid := Pid}, Sql, Params) when is_pid(Pid), is_binary(Sql), is_list(Params) ->
    gen_server:call(Pid, {exec, Sql, Params}, ?CALL_TIMEOUT);
exec(Pid, Sql, Params) when is_pid(Pid), is_binary(Sql), is_list(Params) ->
    gen_server:call(Pid, {exec, Sql, Params}, ?CALL_TIMEOUT).

-spec exec_script(map() | pid(), binary()) -> ok | {error, term()}.
exec_script(#{pid := Pid}, Sql) when is_pid(Pid), is_binary(Sql) ->
    gen_server:call(Pid, {exec_script, Sql}, ?CALL_TIMEOUT);
exec_script(Pid, Sql) when is_pid(Pid), is_binary(Sql) ->
    gen_server:call(Pid, {exec_script, Sql}, ?CALL_TIMEOUT).

init(#{file := File}) ->
    case application:ensure_all_started(esqlite) of
        {ok, _} ->
            open_db(File);
        {error, Reason} ->
            {stop, {esqlite, Reason}}
    end.

handle_call({exec, Sql, Params}, _From, #{conn := Conn} = State) ->
    {reply, do_exec(Conn, Sql, Params), State};
handle_call({exec_script, Sql}, _From, #{conn := Conn} = State) ->
    {reply, do_script(Conn, Sql), State};
handle_call(_Request, _From, State) ->
    {reply, {error, bad_request}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, #{conn := Conn}) ->
    _ = esqlite3:close(Conn),
    ok;
terminate(_Reason, _State) ->
    ok.

code_change(_Old, State, _Extra) ->
    {ok, State}.

%% `esqlite3:open/1` takes a latin1 string. A binary is `invalid_filename`.
open_db(File) ->
    case esqlite3:open(path(File)) of
        {ok, Conn} ->
            case configure(Conn) of
                ok ->
                    {ok, #{conn => Conn}};
                {error, Reason} ->
                    _ = esqlite3:close(Conn),
                    {stop, Reason}
            end;
        {error, Reason} ->
            {stop, Reason}
    end.

%% Per connection. The store already set WAL. Do not set journal_mode.
%% Foreign keys are off unless this connection turns them on.
configure(Conn) ->
    case esqlite3:exec(Conn, <<"PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;">>) of
        ok ->
            case esqlite3:q(Conn, <<"PRAGMA foreign_keys">>) of
                [[1]] ->
                    ok;
                Other ->
                    {error, {foreign_keys, Other}}
            end;
        {error, _} = Error ->
            Error
    end.

path(File) when is_list(File) ->
    File;
path(File) when is_binary(File) ->
    binary_to_list(File).

do_script(Conn, Sql) ->
    case esqlite3:exec(Conn, Sql) of
        ok ->
            ok;
        {error, _} = Error ->
            Error
    end.

do_exec(Conn, Sql, Params) ->
    case esqlite3:q(Conn, Sql, bind_params(Params)) of
        {error, Code} = Error ->
            map_error(Conn, Sql, Params, Code, Error);
        Rows when is_list(Rows) ->
            finish(Conn, Sql, Params, Rows)
    end.

%% Insert constraint is the race. A missing table is not `duplicate`.
%% If `link_internal` errors and more than one stream matches, that is
%% `{error, {ambiguous_stream, Id}}`, not the driver code. A no-op link
%% takes the same branch from `changes/1`.
map_error(Conn, Sql, Params, Code, Error) ->
    case insert_statement(Sql) andalso constraint(Code) of
        true ->
            duplicate;
        false ->
            link_error(Conn, Sql, Params, Error)
    end.

link_error(Conn, Sql, Params, Error) ->
    case link_statement(Sql) andalso stream_count(Conn, Sql, Params) of
        {ok, N} when N > 1 ->
            {error, {ambiguous_stream, original_id(Params)}};
        _ ->
            Error
    end.

constraint(Code) when is_integer(Code) ->
    (Code band 16#FF) =:= ?SQLITE_CONSTRAINT;
constraint(_) ->
    false.

finish(Conn, Sql, Params, Rows) ->
    case query_statement(Sql) of
        true ->
            {ok, normalize_rows(Sql, Rows)};
        false ->
            affected(Conn, Sql, Params)
    end.

affected(Conn, Sql, Params) ->
    case esqlite3:changes(Conn) of
        N when is_integer(N), N > 0 ->
            {ok, N};
        N when is_integer(N), N =:= 0 ->
            unchanged(Conn, Sql, Params);
        Other ->
            {error, {bad_changes, Other}}
    end.

%% `link_internal` updates nothing when the count is not 1. Count 0 is
%% ok. More than one `streams` row is not a failed append.
unchanged(Conn, Sql, Params) ->
    case link_statement(Sql) of
        true ->
            ambiguous_or_ok(Conn, Sql, Params);
        false ->
            {ok, 0}
    end.

ambiguous_or_ok(Conn, Sql, Params) ->
    case stream_count(Conn, Sql, Params) of
        {ok, N} when N > 1 ->
            {error, {ambiguous_stream, original_id(Params)}};
        {ok, _} ->
            {ok, 0};
        {error, _} = Error ->
            Error
    end.

stream_count(Conn, Sql, Params) ->
    case count_sql(Sql) of
        {ok, CountSql} ->
            case esqlite3:q(Conn, CountSql, bind_params(Params)) of
                [[N]] when is_integer(N) ->
                    {ok, N};
                {error, _} = Error ->
                    Error;
                Other ->
                    {error, {ambiguous_check, Other}}
            end;
        error ->
            {error, {ambiguous_check, missing_count}}
    end.

%% The count predicate is already in the statement the machine passed.
%% The first `)` is the one in `COUNT(*)`. The subquery ends at the
%% `)` after `?1`. Run that fragment. Do not invent a second copy of the op.
count_sql(Sql) ->
    Marker = <<"SELECT COUNT(*)">>,
    case binary:match(Sql, Marker) of
        {Start, _} ->
            Rest = binary:part(Sql, Start, byte_size(Sql) - Start),
            case binary:match(Rest, <<"?">>) of
                {Q, _} ->
                    After = binary:part(Rest, Q, byte_size(Rest) - Q),
                    case binary:match(After, <<")">>) of
                        {End, _} ->
                            {ok, binary:part(Rest, 0, Q + End)};
                        nomatch ->
                            error
                    end;
                nomatch ->
                    error
            end;
        nomatch ->
            error
    end.

original_id([{text, Id} | _]) when is_binary(Id) ->
    Id;
original_id(_) ->
    unknown.

%% Numbered parameters. `?1` used three times is still index 1.
bind_params(Params) ->
    bind_params(Params, 1, []).

bind_params([], _N, Acc) ->
    lists:reverse(Acc);
bind_params([Param | Rest], N, Acc) ->
    Name = iolist_to_binary([$?, integer_to_binary(N)]),
    bind_params(Rest, N + 1, [{Name, bind_value(Param)} | Acc]).

bind_value({text, Bin}) when is_binary(Bin) ->
    {text, Bin};
bind_value({bytes, Bin}) when is_binary(Bin) ->
    {blob, Bin};
bind_value({int, N}) when is_integer(N) ->
    {int64, N}.

query_statement(Sql) ->
    case first_word(Sql) of
        <<"select">> ->
            true;
        <<"with">> ->
            true;
        <<"pragma">> ->
            true;
        _ ->
            false
    end.

insert_statement(Sql) ->
    first_word(Sql) =:= <<"insert">>.

link_statement(Sql) ->
    first_word(Sql) =:= <<"update">> andalso
        binary:match(Sql, <<"stream_id_internal">>) =/= nomatch andalso
        binary:match(Sql, <<"COUNT(*)">>) =/= nomatch.

normalize_rows(Sql, Rows) ->
    case select_key(Sql) of
        true ->
            [normalize_key_row(Row) || Row <- Rows];
        false ->
            [normalize_row(Row) || Row <- Rows]
    end.

select_key(Sql) ->
    query_statement(Sql) andalso
        binary:match(Sql, <<"key_material">>) =/= nomatch andalso
        binary:match(Sql, <<"wrapped">>) =/= nomatch andalso
        binary:match(Sql, <<"SELECT id_original">>) =:= nomatch.

normalize_key_row([Key, Alg, Wrapped]) ->
    [cell(Key), cell(Alg), wrapped_bool(Wrapped)];
normalize_key_row(Row) ->
    normalize_row(Row).

normalize_row(Row) when is_list(Row) ->
    [cell(Cell) || Cell <- Row].

%% `undefined` is SQLite NULL. A list is not a key.
cell(undefined) ->
    null;
cell(null) ->
    null;
cell(true) ->
    true;
cell(false) ->
    false;
cell(N) when is_integer(N) ->
    N;
cell(Bin) when is_binary(Bin) ->
    Bin;
cell(List) when is_list(List) ->
    iolist_to_binary(List).

wrapped_bool(1) ->
    true;
wrapped_bool(true) ->
    true;
wrapped_bool(_) ->
    false.

first_word(Sql) ->
    first_word(string:lowercase(string:trim(Sql, leading)), <<>>).

first_word(<<C, _/binary>>, Acc) when C =:= $ ; C =:= $\n; C =:= $\r; C =:= $\t; C =:= $(; C =:= $; ->
    Acc;
first_word(<<C, Rest/binary>>, Acc) ->
    first_word(Rest, <<Acc/binary, C>>);
first_word(<<>>, Acc) ->
    Acc.
