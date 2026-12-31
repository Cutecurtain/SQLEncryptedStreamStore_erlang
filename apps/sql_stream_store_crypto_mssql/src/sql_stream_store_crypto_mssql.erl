%%%-------------------------------------------------------------------
%% @doc SQL Server key adapter. Connect, bind, normalize, batch split.
%%
%% Does not encrypt, does not call `sql_stream_store`, and does not
%% return `shredded`. SQL lives in `priv/stream_encryption_keys.sql`.
%% This application does not start `odbc`.
%%
%% Driver 18, with the store's connect options, does not return
%% SQLSTATE 23000 for a primary-key clash. The spiked tuple is
%% `{"01000", 3621, Message}` and the message still contains
%% `Violation of PRIMARY KEY constraint` and `duplicate key`. 23000 is
%% mapped as well. A missing table is `{"42S02", 208, _}` and is not
%% `duplicate`.
%%
%% `VARBINARY` comes back as a hex character list, or as a hex binary
%% when `binary_strings` is on. `NVARCHAR` comes back as UTF-16LE.
%% `BIT` comes back as `true` or `false`; `0` and `1` are accepted too.
%% @end
%%%-------------------------------------------------------------------

-module(sql_stream_store_crypto_mssql).

-behaviour(sql_stream_store_crypto_keys).

%% OTP 29 deprecates odbc. Suppress only the functions this module calls.
-compile({nowarn_deprecated_function, [
    {odbc, sql_query, 3},
    {odbc, param_query, 4},
    {odbc, disconnect, 1}
]}).

-export([start_link/1, exec/3, exec_script/2]).

-define(TIMEOUT, 30000).

-spec start_link(map()) -> {ok, {keys, module(), map()}} | {error, term()}.
start_link(#{connect := Connect} = State) when is_function(Connect, 0) ->
    {ok, {keys, ?MODULE, State#{app => ?MODULE}}};
start_link(Opts) ->
    {error, {bad_options, Opts}}.

-spec exec(map(), binary(), [sql_stream_store_crypto_keys:param()]) ->
    {ok, sql_stream_store_crypto_keys:rows()} |
    {ok, non_neg_integer()} |
    duplicate |
    {error, term()}.
exec(State, Sql, Params) when is_binary(Sql), is_list(Params) ->
    case with_connection(State, fun(Conn) ->
        run_exec(Conn, Sql, Params)
    end) of
        {error, Reason} = Error ->
            %% A later parameterized DELETE on a fresh connection can
            %% return a garbage SQLSTATE and "No SQL-driver information
            %% available." The statement did not run. Retry once with
            %% literals. Do not hide any other error.
            case driver_info_missing(Reason) of
                true ->
                    with_connection(State, fun(Conn) ->
                        run_literal(Conn, Sql, Params)
                    end);
                false ->
                    Error
            end;
        Other ->
            Other
    end.

-spec exec_script(map(), binary()) -> ok | {error, term()}.
exec_script(State, Sql) when is_binary(Sql) ->
    with_connection(State, fun(Conn) ->
        run_batches(Conn, split_go(Sql))
    end).

%% The container returns `{ok, Pid, String}`. The contract's connect
%% fun returns `{ok, Ref}`. Accept both. A failed disconnect must not
%% replace the query result, so it cannot throw out of `after`.
with_connection(State, Fun) ->
    case connect(State) of
        {ok, Conn} ->
            try
                Fun(Conn)
            after
                disconnect(Conn)
            end;
        {error, _} = Error ->
            Error
    end.

connect(#{connect := Connect}) ->
    case Connect() of
        {ok, Conn} when is_pid(Conn) ->
            {ok, Conn};
        {ok, Conn, _String} when is_pid(Conn) ->
            {ok, Conn};
        {error, _} = Error ->
            Error;
        Other ->
            {error, {bad_connect, Other}}
    end;
connect(_) ->
    {error, missing_connect}.

disconnect(Conn) ->
    try odbc:disconnect(Conn) of
        ok ->
            ok;
        {error, _} ->
            ok
    catch
        _:_ ->
            ok
    end.

run_literal(Conn, Sql, Params) ->
    case literal_sql(Sql, Params) of
        {ok, Literal} ->
            query_result(Literal, Params, odbc:sql_query(Conn, binary_to_list(Literal), ?TIMEOUT));
        {error, _} = Error ->
            Error
    end.

literal_sql(Sql, []) ->
    case binary:match(Sql, <<"?">>) of
        nomatch ->
            {ok, Sql};
        _ ->
            {error, {missing_param, Sql}}
    end;
literal_sql(Sql, [Param | Rest]) ->
    case binary:match(Sql, <<"?">>) of
        {Pos, 1} ->
            case param_literal(Param) of
                {ok, Lit} ->
                    Before = binary:part(Sql, 0, Pos),
                    After = binary:part(Sql, Pos + 1, byte_size(Sql) - Pos - 1),
                    literal_sql(<<Before/binary, Lit/binary, After/binary>>, Rest);
                {error, _} = Error ->
                    Error
            end;
        nomatch ->
            {error, {missing_marker, Sql}}
    end.

%% NCHAR() avoids quoting and a client code page. Integers and hex are
%% not attacker-controlled text.
param_literal({text, Bin}) when is_binary(Bin) ->
    case unicode:characters_to_list(Bin) of
        Chars when is_list(Chars) ->
            {ok, nchar_expr(Chars)};
        Error ->
            {error, {bad_text, Error}}
    end;
param_literal({bytes, Bin}) when is_binary(Bin) ->
    Hex = binary:encode_hex(Bin),
    {ok, <<"CONVERT(VARBINARY(1024), '", Hex/binary, "', 2)">>};
param_literal({int, N}) when is_integer(N) ->
    {ok, integer_to_binary(N)};
param_literal(Other) ->
    {error, {bad_param, Other}}.

nchar_expr([]) ->
    <<"N''">>;
nchar_expr(Chars) ->
    iolist_to_binary(lists:join("+", [["NCHAR(", integer_to_list(C), ")"] || C <- Chars])).

driver_info_missing(Reason) ->
    contains(error_text(message_of(Reason)), "No SQL-driver information available").

run_exec(Conn, Sql, []) ->
    query_result(Sql, [], odbc:sql_query(Conn, binary_to_list(Sql), ?TIMEOUT));
run_exec(Conn, Sql, Params) ->
    case odbc_params(Params) of
        {ok, Odbc} ->
            query_result(
                Sql,
                Params,
                odbc:param_query(Conn, binary_to_list(Sql), Odbc, ?TIMEOUT)
            );
        {error, _} = Error ->
            Error
    end.

run_batches(_Conn, []) ->
    ok;
run_batches(Conn, [Batch | Rest]) ->
    case script_result(odbc:sql_query(Conn, binary_to_list(Batch), ?TIMEOUT)) of
        ok ->
            run_batches(Conn, Rest);
        {error, _} = Error ->
            Error
    end.

%% A line that is only `GO`. `odbc` does not treat `GO` as a batch
%% separator; the server parses it as an identifier.
split_go(Sql) ->
    split_go(binary:split(Sql, <<"\n">>, [global]), [], []).

split_go([], Current, Batches) ->
    lists:reverse(keep_batch(Current, Batches));
split_go([Line | Rest], Current, Batches) ->
    case string:trim(strip_cr(Line)) of
        <<"GO">> ->
            split_go(Rest, [], keep_batch(Current, Batches));
        _ ->
            split_go(Rest, [Line | Current], Batches)
    end.

keep_batch(RevLines, Batches) ->
    Text = iolist_to_binary(lists:join(<<"\n">>, lists:reverse(RevLines))),
    case string:trim(Text) of
        <<>> ->
            Batches;
        _ ->
            [Text | Batches]
    end.

strip_cr(<<>>) ->
    <<>>;
strip_cr(Line) ->
    case binary:last(Line) of
        $\r ->
            binary:part(Line, 0, byte_size(Line) - 1);
        _ ->
            Line
    end.

odbc_params(Params) ->
    odbc_params(Params, []).

odbc_params([], Acc) ->
    {ok, lists:reverse(Acc)};
odbc_params([Param | Rest], Acc) ->
    case odbc_param(Param) of
        {ok, Odbc} ->
            odbc_params(Rest, [Odbc | Acc]);
        {error, _} = Error ->
            Error
    end.

%% `sql_wlongvarchar` is ntext. SQL Server will not compare that to
%% NVARCHAR (`42000` / `402`). IdOriginal and Algorithm are NVARCHAR.
odbc_param({text, Bin}) when is_binary(Bin) ->
    case unicode:characters_to_binary(Bin, utf8, {utf16, little}) of
        Utf16 when is_binary(Utf16) ->
            {ok, {{sql_wvarchar, max(1, byte_size(Utf16) div 2)}, [Utf16]}};
        Error ->
            {error, {bad_text, Error}}
    end;
odbc_param({bytes, Bin}) when is_binary(Bin) ->
    Hex = binary:encode_hex(Bin),
    {ok, {{sql_varchar, max(1, byte_size(Hex))}, [binary_to_list(Hex)]}};
odbc_param({int, N}) when is_integer(N) ->
    {ok, {sql_integer, [N]}};
odbc_param(Other) ->
    {error, {bad_param, Other}}.

query_result(_Sql, _Params, {updated, N}) when is_integer(N), N >= 0 ->
    {ok, N};
query_result(Sql, _Params, {selected, _Cols, Rows}) ->
    normalize_rows(Sql, Rows);
query_result(Sql, Params, {error, Reason}) ->
    map_error(Reason, Params, Sql);
query_result(Sql, Params, List) when is_list(List) ->
    case first_error(List) of
        {error, Reason} ->
            map_error(Reason, Params, Sql);
        ok ->
            case selected_rows(List) of
                [] ->
                    {ok, updated_count(List)};
                Rows ->
                    normalize_rows(Sql, Rows)
            end
    end;
query_result(_Sql, _Params, Other) ->
    {error, {unexpected_result, Other}}.

%% CREATE TABLE on NVARCHAR(1000) PK returns `{error, {"01000", 1945, Warning}}`
%% and the table exists. The same SQLSTATE and native code is returned
%% when `dbo.Streams` is missing, with `references invalid table` in the
%% text. Only the warning is success.
script_result({updated, _}) ->
    ok;
script_result({selected, _, _}) ->
    ok;
script_result({error, Reason}) ->
    script_error(Reason);
script_result(List) when is_list(List) ->
    script_results(List);
script_result(Other) ->
    {error, {unexpected_result, Other}}.

script_results([]) ->
    ok;
script_results([Item | Rest]) ->
    case script_result(Item) of
        ok ->
            script_results(Rest);
        {error, _} = Error ->
            Error
    end.

script_error({"01000", _, Message} = Reason) ->
    case failure_text(error_text(Message)) of
        true ->
            {error, Reason};
        false ->
            ok
    end;
script_error(Reason) ->
    {error, Reason}.

map_error(Reason, Params, _Sql) ->
    Text = error_text(message_of(Reason)),
    case ambiguous_reason(Reason, Text) of
        true ->
            {error, {ambiguous_stream, text_param(Params)}};
        false ->
            case duplicate_reason(Reason, Text) of
                true ->
                    duplicate;
                false ->
                    {error, Reason}
            end
    end.

ambiguous_reason({_, 512, _}, _Text) ->
    true;
ambiguous_reason(_, Text) ->
    contains(Text, "Subquery returned more than 1 value").

duplicate_reason({"23000", _, _}, _Text) ->
    true;
duplicate_reason({_, Native, _}, _Text) when Native =:= 2627; Native =:= 2601 ->
    true;
duplicate_reason(_, Text) ->
    contains(Text, "duplicate key") orelse
        contains(Text, "Violation of PRIMARY KEY") orelse
        contains(Text, "Violation of UNIQUE KEY") orelse
        contains(Text, "UNIQUE KEY constraint") orelse
        contains(Text, "unique index").

failure_text(Text) ->
    contains(Text, "references invalid table") orelse
        contains(Text, "Could not create constraint") orelse
        contains(Text, "The statement has been terminated") orelse
        contains(Text, "Invalid object name") orelse
        contains(Text, "See previous errors") orelse
        contains(Text, "Incorrect syntax").

text_param(Params) ->
    case lists:keyfind(text, 1, Params) of
        {text, Id} ->
            Id;
        false ->
            undefined
    end.

message_of({_State, _Native, Message}) ->
    Message;
message_of(Message) ->
    Message.

first_error([]) ->
    ok;
first_error([{error, Reason} | _]) ->
    {error, Reason};
first_error([_ | Rest]) ->
    first_error(Rest).

selected_rows(List) ->
    lists:append([Rows || {selected, _, Rows} <- List]).

updated_count(List) ->
    lists:foldl(
        fun
            ({updated, N}, Acc) when is_integer(N), N >= 0 ->
                Acc + N;
            (_, Acc) ->
                Acc
        end,
        0,
        List
    ).

normalize_rows(Sql, Rows) ->
    case is_key_select(Sql) of
        true ->
            normalize_key_rows(Rows, []);
        false ->
            {ok, [generic_row(Row) || Row <- Rows]}
    end.

is_key_select(Sql) ->
    binary:match(Sql, <<"KeyMaterial">>) =/= nomatch andalso
        binary:match(Sql, <<"Algorithm">>) =/= nomatch andalso
        binary:match(Sql, <<"Wrapped">>) =/= nomatch andalso
        binary:match(Sql, <<"SELECT IdOriginal">>) =:= nomatch.

normalize_key_rows([], Acc) ->
    {ok, lists:reverse(Acc)};
normalize_key_rows([Row | Rest], Acc) ->
    case cells(Row) of
        [Key, Alg, Wrapped] ->
            case {bytes_cell(Key), text_cell(Alg), bool_cell(Wrapped)} of
                {{error, Reason}, _, _} ->
                    {error, Reason};
                {_, {error, Reason}, _} ->
                    {error, Reason};
                {_, _, {error, Reason}} ->
                    {error, Reason};
                {KeyBin, AlgBin, Flag} ->
                    normalize_key_rows(Rest, [[KeyBin, AlgBin, Flag] | Acc])
            end;
        Other ->
            {error, {bad_key_row, Other}}
    end.

generic_row(Row) ->
    [generic_cell(Cell) || Cell <- cells(Row)].

generic_cell(null) ->
    null;
generic_cell(true) ->
    true;
generic_cell(false) ->
    false;
generic_cell(N) when is_integer(N) ->
    N;
generic_cell(Bin) when is_binary(Bin) ->
    case text_cell(Bin) of
        {error, _} ->
            Bin;
        Text ->
            Text
    end;
generic_cell(List) when is_list(List) ->
    case text_cell(List) of
        {error, _} ->
            List;
        Text ->
            Text
    end;
generic_cell(Other) ->
    Other.

%% Driver 18 returns VARBINARY as hex text, not raw bytes and not
%% `{sql_binary, List}`. A list of byte values is still accepted.
bytes_cell(null) ->
    null;
bytes_cell({sql_binary, List}) when is_list(List) ->
    bytes_list(List);
bytes_cell(Bin) when is_binary(Bin) ->
    case is_hex_binary(Bin) of
        true ->
            binary:decode_hex(Bin);
        false ->
            Bin
    end;
bytes_cell(List) when is_list(List) ->
    bytes_list(List);
bytes_cell(Other) ->
    {error, {bad_bytes, Other}}.

bytes_list(List) ->
    case is_hex_chars(List) of
        true ->
            binary:decode_hex(list_to_binary(List));
        false ->
            try list_to_binary(List) of
                Bin ->
                    Bin
            catch
                error:badarg ->
                    {error, {bad_bytes, List}}
            end
    end.

text_cell(null) ->
    null;
text_cell(Bin) when is_binary(Bin) ->
    decode_nvarchar(Bin);
text_cell(List) when is_list(List) ->
    case is_utf16_units(List) of
        true ->
            decode_nvarchar(list_to_binary(List));
        false ->
            case unicode:characters_to_binary(List) of
                Bin when is_binary(Bin) ->
                    Bin;
                Error ->
                    {error, {bad_text, Error}}
            end
    end;
text_cell(Other) ->
    {error, {bad_text, Other}}.

decode_nvarchar(Bin) ->
    case is_utf16le(Bin) of
        true ->
            case unicode:characters_to_binary(Bin, {utf16, little}, utf8) of
                Utf8 when is_binary(Utf8) ->
                    Utf8;
                Error ->
                    {error, {bad_text, Error}}
            end;
        false ->
            Bin
    end.

bool_cell(true) ->
    true;
bool_cell(false) ->
    false;
bool_cell(1) ->
    true;
bool_cell(0) ->
    false;
bool_cell(null) ->
    null;
bool_cell(Other) ->
    case text_cell(Other) of
        <<"1">> ->
            true;
        <<"0">> ->
            false;
        <<"true">> ->
            true;
        <<"false">> ->
            false;
        {error, Reason} ->
            {error, Reason};
        Decoded ->
            {error, {bad_bool, Decoded}}
    end.

cells(Row) when is_tuple(Row) ->
    tuple_to_list(Row);
cells(Row) when is_list(Row) ->
    Row.

is_utf16le(Bin) when is_binary(Bin), byte_size(Bin) > 0, byte_size(Bin) rem 2 =:= 0 ->
    binary:match(Bin, <<0>>) =/= nomatch;
is_utf16le(_) ->
    false.

is_utf16_units(List) when is_list(List), List =/= [], length(List) rem 2 =:= 0 ->
    lists:all(fun(C) -> is_integer(C) andalso C >= 0 andalso C =< 255 end, List) andalso
        lists:member(0, List);
is_utf16_units(_) ->
    false.

is_hex_binary(Bin) when is_binary(Bin), byte_size(Bin) > 0, byte_size(Bin) rem 2 =:= 0 ->
    is_hex_chars(binary_to_list(Bin));
is_hex_binary(_) ->
    false.

is_hex_chars(List) when is_list(List), List =/= [], length(List) rem 2 =:= 0 ->
    lists:all(fun is_hex_char/1, List);
is_hex_chars(_) ->
    false.

is_hex_char(C) when C >= $0, C =< $9 ->
    true;
is_hex_char(C) when C >= $A, C =< $F ->
    true;
is_hex_char(C) when C >= $a, C =< $f ->
    true;
is_hex_char(_) ->
    false.

contains(Text, Needle) when is_list(Text) ->
    string:find(Text, Needle) =/= nomatch;
contains(Text, Needle) when is_binary(Text) ->
    string:find(binary_to_list(Text), Needle) =/= nomatch;
contains(_, _) ->
    false.

error_text(Bin) when is_binary(Bin) ->
    case unicode:characters_to_list(Bin) of
        List when is_list(List) ->
            List;
        _ ->
            case unicode:characters_to_list(Bin, {utf16, little}) of
                List when is_list(List) ->
                    List;
                _ ->
                    binary_to_list(Bin)
            end
    end;
error_text(List) when is_list(List) ->
    List;
error_text(Other) ->
    lists:flatten(io_lib:format("~p", [Other])).
