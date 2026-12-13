%%%-------------------------------------------------------------------
%% @doc SQL loader. No database and no dialect module.
%% @end
%%%-------------------------------------------------------------------

-module(keys_loader_SUITE).

-export([
    all/0,
    splits_on_exact_op_lines/1,
    rejects_a_schema_that_is_not_an_identifier/1,
    missing_schema_is_ok_without_the_token/1
]).

all() ->
    [
        splits_on_exact_op_lines,
        rejects_a_schema_that_is_not_an_identifier,
        missing_schema_is_ok_without_the_token
    ].

splits_on_exact_op_lines(_Config) ->
    Script = <<
        "-- op: ensure\r\n",
        "CREATE TABLE __schema__.t (id int);\r\n",
        "-- op: insert_key\n",
        "INSERT\n",
        "-- op: select_key\n",
        "SELECT key_material, algorithm, wrapped\n",
        "-- op: link_internal\n",
        "UPDATE\n",
        "-- op: delete_original\n",
        "DELETE a\n",
        "-- op: delete_internal\n",
        "DELETE b\n"
    >>,
    {ok, Ops} = sql_stream_store_crypto_keys:split_script(Script),
    true = lists:sort(maps:keys(Ops)) =:=
        lists:sort([ensure, insert_key, select_key, link_internal, delete_original, delete_internal]),
    true = binary:match(maps:get(ensure, Ops), <<"CREATE TABLE __schema__.t">>) =/= nomatch,
    {ok, Sql} = sql_stream_store_crypto_keys:apply_schema(maps:get(ensure, Ops), <<"dbo">>),
    nomatch = binary:match(Sql, <<"__schema__">>),
    true = binary:match(Sql, <<"dbo.t">>) =/= nomatch,
    {error, {unknown_op, <<"nope">>}} = sql_stream_store_crypto_keys:split_script(<<"-- op: nope\n">>).

rejects_a_schema_that_is_not_an_identifier(_Config) ->
    {error, {invalid_schema, <<"dbo;drop">>}} =
        sql_stream_store_crypto_keys:apply_schema(<<"__schema__.t">>, <<"dbo;drop">>),
    {error, {invalid_schema, <<>>}} =
        sql_stream_store_crypto_keys:apply_schema(<<"__schema__.t">>, <<>>),
    {error, {invalid_schema, undefined}} =
        sql_stream_store_crypto_keys:apply_schema(<<"__schema__.t">>, undefined).

missing_schema_is_ok_without_the_token(_Config) ->
    {ok, <<"SELECT 1">>} = sql_stream_store_crypto_keys:apply_schema(<<"SELECT 1">>, undefined).
