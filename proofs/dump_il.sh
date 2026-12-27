#!/bin/sh
# usage: dump_il.sh <OracleHost.dll>    writes the IL of the methods that are compared
exec dotnet "$1" il Flags.UpdateFlags Flags.SetOverflow Flags.SetCarry Flags.ToValue Flags.FromValue \
  Register.GetValueData Register.SetValueData Register.GetDataLen \
  OpAdds OpAddc OpSubb OpSubc OpComp OpMult OpDivs OpAnd OpOr OpXor OpNot OpTest OpAsr OpLsr OpLsl OpAsl \
  OpJump OpJc OpJae OpJz OpJnz OpJv OpJnv OpJmi OpJpl OpJg OpJge OpJl OpJle OpJa OpJbe OpJt OpJnt
