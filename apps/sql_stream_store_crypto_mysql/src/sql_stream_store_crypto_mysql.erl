%%%-------------------------------------------------------------------
%% @doc MySQL key adapter.
%%
%% `exec/3` and `exec_script/2` only. No envelope code, no call into
%% `sql_stream_store`, and no `shredded` atom. SQL lives in
%% `priv/stream_encryption_keys.sql`. This module binds, runs
%% that text, and normalizes driver values.
%%
%% Each call opens its own connection and `mysql:stop/1` in `after`.
%% The connection's database is the scope. The key table sits next to
%% `streams`. There is no second database and no schema prefix.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_mysql).

-behaviour(sql_stream_store_crypto_keys).

-export([start_link/1, exec/3, exec_script/2]).

-define(NAMES, <<"SET NAMES utf8mb4">>).
%% mysql 1.9.1 on MySQL 5.6.51. Spiked. Do not match SQLSTATE 23000:
%% a foreign-key failure is `{1452, <<"23000">>, _}` and must stay an error.
-define(DUP_ENTRY, 1062).
%% Scalar subquery, more than one row. Not spiked on the plan table:
%% that CREATE TABLE never succeeded on this server. MySQL's code for
%% "Subquery returns more than 1 row" is 1242.
-define(SUBQUERY_CARDINALITY, 1242).

-spec start_link(#{connect := fun(() -> {ok, pid()} | {error, term()})}) ->
    {ok, {keys, module(), map()}}.
start_link(#{connect := Connect} = State) when is_function(Connect, 0) ->
    {ok, {keys, ?MODULE, State#{app => ?MODULE}}}.

-spec exec(map(), binary(), [sql_stream_store_crypto_keys:param()]) ->
    {ok, sql_stream_store_crypto_keys:rows()}
    | {ok, non_neg_integer()}
    | duplicate
    | {error, term()}.
exec(#{connect := Connect} = State, Sql, Params)
    when is_function(Connect, 0), is_binary(Sql), is_list(Params) ->
    case bind(Params) of
        {ok, Values} ->
            case placeholder_count(Sql) =:= length(Params) of
                true ->
                    with_conn(State, fun(Conn) -> query(Conn, Sql, Params, Values) end);
                false ->
                    {error, {bad_bind, Params}}
            end;
        {error, _} = Error ->
            Error
    end;
exec(_State, Sql, Params) ->
    {error, {bad_call, Sql, Params}}.

-spec exec_script(map(), binary()) -> ok | {error, term()}.
exec_script(#{connect := Connect} = State, Sql)
    when is_function(Connect, 0), is_binary(Sql) ->
    with_conn(State, fun(Conn) ->
        case mysql:query(Conn, Sql) of
            ok ->
                ok;
            {ok, _Columns, _Rows} ->
                ok;
            {ok, Sets} when is_list(Sets) ->
                ok;
            {error, Reason} ->
                {error, Reason}
        end
    end);
exec_script(_State, Sql) ->
    {error, {bad_script, Sql}}.

%% Sibling `connection_opts/1` does not set a charset. The driver
%% handshake on MySQL >= 5.5.3 asks for utf8mb4, but the connect fun
%% itself does not. `SET NAMES` is idempotent if the caller already did.
with_conn(#{connect := Connect}, Fun) ->
    case Connect() of
        {ok, Conn} when is_pid(Conn) ->
            try
                case mysql:query(Conn, ?NAMES) of
                    ok ->
                        Fun(Conn);
                    {error, Reason} ->
                        {error, Reason}
                end
            catch
                Class:Caught:Stack ->
                    {error, {Class, Caught, Stack}}
            after
                stop_conn(Conn)
            end;
        {error, Reason} ->
            {error, Reason};
        Other ->
            {error, {bad_connect, Other}}
    end.

stop_conn(Conn) ->
    try mysql:stop(Conn) of
        ok ->
            ok
    catch
        _:_ ->
            ok
    end.

query(Conn, Sql, Params, Values) ->
    case mysql:query(Conn, Sql, Values) of
        ok ->
            affected(Conn);
        {ok, _Columns, Rows} ->
            {ok, normalize_rows(Sql, Rows)};
        {ok, Sets} when is_list(Sets) ->
            {error, {unexpected_result, Sets}};
        {error, Reason} ->
            map_error(Reason, Params)
    end.

affected(Conn) ->
    case mysql:affected_rows(Conn) of
        N when is_integer(N), N >= 0 ->
            {ok, N};
        N ->
            {error, {bad_affected, N}}
    end.

map_error({?DUP_ENTRY, _State, _Msg}, _Params) ->
    duplicate;
map_error({?SUBQUERY_CARDINALITY, _State, _Msg}, Params) ->
    {error, {ambiguous_stream, text_id(Params)}};
map_error(Reason, _Params) ->
    {error, Reason}.

text_id(Params) ->
    case lists:keyfind(text, 1, Params) of
        {text, Id} ->
            Id;
        false ->
            undefined
    end.

is_select_key(Sql) ->
    binary:match(Sql, <<"SELECT key_material">>) =/= nomatch andalso
        binary:match(Sql, <<"wrapped">>) =/= nomatch andalso
        binary:match(Sql, <<"SELECT id_original">>) =:= nomatch.

normalize_rows(Sql, Rows) ->
    case is_select_key(Sql) of
        true ->
            [normalize_key_row(Row) || Row <- Rows];
        false ->
            [normalize_cells(Row) || Row <- Rows]
    end.

normalize_key_row([Key, Alg, Wrapped]) ->
    [to_binary(Key), to_binary(Alg), to_bool(Wrapped)];
normalize_key_row(Row) ->
    normalize_cells(Row).

normalize_cells(Row) ->
    [normalize_cell(Cell) || Cell <- Row].

normalize_cell(null) ->
    null;
normalize_cell(Bin) when is_binary(Bin) ->
    Bin;
normalize_cell(List) when is_list(List) ->
    iolist_to_binary(List);
normalize_cell(Cell) ->
    Cell.

to_binary(null) ->
    null;
to_binary(Bin) when is_binary(Bin) ->
    Bin;
to_binary(List) when is_list(List) ->
    iolist_to_binary(List).

%% `wrapped` is TINYINT. mysql 1.9.1 returns `0` or `1`, not a boolean.
to_bool(0) ->
    false;
to_bool(1) ->
    true;
to_bool(false) ->
    false;
to_bool(true) ->
    true;
to_bool(Other) ->
    Other.

bind(Params) ->
    bind(Params, []).

bind([], Acc) ->
    {ok, lists:reverse(Acc)};
bind([{text, Bin} | Rest], Acc) when is_binary(Bin) ->
    bind(Rest, [Bin | Acc]);
bind([{bytes, Bin} | Rest], Acc) when is_binary(Bin) ->
    bind(Rest, [Bin | Acc]);
bind([{int, N} | Rest], Acc) when is_integer(N) ->
    bind(Rest, [N | Acc]);
bind([Other | _], _Acc) ->
    {error, {bad_param, Other}}.

%% A `?` in a `--` comment is not a marker. Counting it makes
%% `link_internal` look like a bad bind.
placeholder_count(Sql) ->
    length(binary:matches(strip_comments(Sql), <<"?">>)).

strip_comments(Sql) ->
    Lines = binary:split(Sql, <<"\n">>, [global]),
    iolist_to_binary([strip_line(Line) || Line <- Lines]).

strip_line(Line) ->
    case binary:match(Line, <<"--">>) of
        nomatch ->
            <<Line/binary, "\n">>;
        {Pos, _} ->
            <<(binary:part(Line, 0, Pos))/binary, "\n">>
    end.
