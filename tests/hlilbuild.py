"""Helpers to build fake High Level IL trees and functions for the adapter and plugin tests."""

from __future__ import annotations

from typing import Any, List, Optional

import binaryninja as bn


def view(data: bytes = b"\x00" * 64, start: int = 0x1000) -> bn.BinaryView:
    return bn.BinaryView(data, start=start, filename="driver.sys", view_type="PE")


def function(bv: bn.BinaryView, start: int = 0x1400, name: str = "HsmpOpCreatePlaceholders") -> bn.Function:
    return bv.add_function(start, name)


def hl(func: bn.Function) -> bn.HighLevelILFunction:
    return func.hlil


def var(func: bn.Function, name: str, type_name: Optional[str] = None, address: int = 0) -> bn.HighLevelILVar:
    variable = bn.Variable(name, type_name)
    return bn.HighLevelILVar(func.hlil, variable, address=address)


def param(func: bn.Function, name: str, type_name: Optional[str] = None) -> bn.Variable:
    variable = bn.Variable(name, type_name)
    func.parameter_vars.append(variable)
    return variable


def const(func: bn.Function, value: int, size: int = 4, address: int = 0) -> bn.HighLevelILConst:
    return bn.HighLevelILConst(func.hlil, value, size, address)


def const_ptr(func: bn.Function, value: int, address: int = 0) -> bn.HighLevelILConstPtr:
    return bn.HighLevelILConstPtr(func.hlil, value, 8, address)


def deref_field(func: bn.Function, src: Any, offset: int, size: int = 4,
                address: int = 0) -> bn.HighLevelILDerefField:
    return bn.HighLevelILDerefField(func.hlil, src, offset, None, size, address)


def deref(func: bn.Function, src: Any, size: int = 4, address: int = 0) -> bn.HighLevelILDeref:
    return bn.HighLevelILDeref(func.hlil, src, size, address)


def add(func: bn.Function, left: Any, right: Any, address: int = 0) -> bn.HighLevelILAdd:
    return bn.HighLevelILAdd(func.hlil, left, right, 8, address)


def var_init(func: bn.Function, name: str, src: Any, type_name: Optional[str] = None,
             address: int = 0) -> bn.HighLevelILVarInit:
    return bn.HighLevelILVarInit(func.hlil, bn.Variable(name, type_name), src, address)


def assign(func: bn.Function, dest: Any, src: Any, address: int = 0) -> bn.HighLevelILAssign:
    return bn.HighLevelILAssign(func.hlil, dest, src, address)


def cmp_e(func: bn.Function, left: Any, right: Any, address: int = 0) -> bn.HighLevelILCmpE:
    return bn.HighLevelILCmpE(func.hlil, left, right, 1, address)


def if_(func: bn.Function, condition: Any, true: Any, false: Any = None,
        address: int = 0) -> bn.HighLevelILIf:
    return bn.HighLevelILIf(func.hlil, condition, true, false, address)


def block(func: bn.Function, body: List[Any], address: int = 0) -> bn.HighLevelILBlock:
    return bn.HighLevelILBlock(func.hlil, body, address)


def call(func: bn.Function, name: str, params: List[Any], bv: Optional[bn.BinaryView] = None,
         address: int = 0, callee_address: int = 0x9000) -> bn.HighLevelILCall:
    if bv is not None:
        bv.define_symbol(callee_address, name)
    dest = const_ptr(func, callee_address, address)
    return bn.HighLevelILCall(func.hlil, dest, params, address)


def import_call(func: bn.Function, name: str, params: List[Any], bv: bn.BinaryView, address: int = 0,
                slot_address: int = 0x9800, extern: bool = False) -> bn.HighLevelILCall:
    """A call through an import slot (HLIL_IMPORT, or HLIL_EXTERN_PTR with ``extern``), as a PE driver's API call."""
    bv.define_symbol(slot_address, name)
    if extern:
        dest = bn.HighLevelILExternPtr(func.hlil, slot_address, 0, 8, address)
    else:
        dest = bn.HighLevelILImport(func.hlil, slot_address, 8, address)
    return bn.HighLevelILCall(func.hlil, dest, params, address)


def set_root(func: bn.Function, root: Any) -> None:
    func.hlil.root = root
