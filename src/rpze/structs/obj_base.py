# -*- coding: utf_8 -*-
"""
描述 pvz 中数据结构的基类和基本函数.
"""
import abc
from collections.abc import Sequence, Iterator, Callable
from enum import IntEnum
from typing import ClassVar, Self, TypeVar, overload, SupportsIndex, Generic, Any, TypeAlias, Final, SupportsInt

from ..basic import asm
from ..basic.exception import PvzStatusError
from ..rp_extend import Controller, ObjType, ObjUuid


class ObjBase(abc.ABC):
    """
    pvz 中的一个对象

    Attributes:
        base_ptr: 对应 pvz 中对象的指针
        controller: 对应 pvz 的 Controller 对象
    """
    __slots__ = ("base_ptr", "controller")

    def __init__(self, base_ptr: int, ctler: Controller):
        """
        一个 ObjBase 对象由一个指向 pvz 中的对象的指针, 和对应游戏的 Controller 构造
        
        Args:
            base_ptr: 游戏中对象的基址
            ctler: 游戏对应的 Controller 对象
        Raises:
            ValueError: base_ptr 为空时抛出
        """
        if base_ptr == 0:
            raise ValueError(f"base_ptr of an {type(self).__name__} object cannot be 0")
        self.base_ptr = base_ptr
        self.controller = ctler

    OBJ_SIZE: ClassVar[int] = NotImplemented
    """对应 pvz 类在 pvz 中的大小, 必须在所有非抽象子类中赋值"""

    def __eq__(self, other: Self) -> bool:
        """
        判断二个 ObjBase 对象是否指向同一游戏的同一位置

        功能更接近于 Python 中的 is.

        Args:
            other : 另一个 ObjBase 对象
        """
        return self.base_ptr == other.base_ptr and (self.controller == other.controller)

    def __ne__(self, other: Self) -> bool:
        return not (self.base_ptr == other.base_ptr and (self.controller == other.controller))

    def __str__(self) -> str:
        return (f"<{type(self).__name__} object at [0x{self.base_ptr:x}] "
                f"of process id {self.controller.pid}>")

    def __repr__(self) -> str:
        return (f"{type(self).__name__}(base_ptr=0x{self.base_ptr:x}, "
                f"ctler=Controller({self.controller.pid}))")


_T = TypeVar("_T")
_T_co = TypeVar("_T_co", covariant=True)
_T_con = TypeVar("_T_con", contravariant=True)


class OffsetProperty(property, Generic[_T_co, _T_con]):
    """
    ObjBase对象在 pvz 内的属性

    两个泛型参数分别表示: 通过对象调用的 __get__ 返回值, __set__ 入参.

    Attributes:
        offset: 属性在游戏中的偏移
    """
    def __init__(self,
                 fget: Callable[[ObjBase], _T_co] | None,
                 fset: Callable[[ObjBase, _T_con], None] | None,
                 fdel: Callable[[ObjBase], None] | None,
                 doc: str | None,
                 offset: int):
        property.__init__(self, fget, fset, fdel, doc)
        self.__doc__ = doc
        self.__objclass__ = ObjBase
        self.offset: Final[int] = offset

    @overload
    def __get__(self, obj: None, owner: type | None = ..., /) -> Self: ...

    @overload
    def __get__(self, obj: Any, owner: type | None = ..., /) -> _T_co: ...

    def __get__(self, *args):
        return property.__get__(self, *args)

    def __set__(self, obj: ObjBase, value: _T_con) -> None:
        return property.__set__(self, obj, value)

    def __delete__(self, obj: ObjBase) -> None:
        return property.__delete__(self, obj)


_OffsetProp: TypeAlias = OffsetProperty[_T, _T]


# property factories 用于生成 ObjBase 对象在 pvz 内的 attribute
def property_bool(offset: int, doc: str) -> _OffsetProp[bool]:
    def _get(self: ObjBase) -> bool:
        return self.controller.read_bool(self.base_ptr + offset)

    def _set(self: ObjBase, value: bool):
        self.controller.write_bool(value, self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, "bool: " + doc, offset)


def property_i8(offset: int, doc: str) -> _OffsetProp[int]:
    def _get(self: ObjBase) -> int:
        return self.controller.read_i8(self.base_ptr + offset)

    def _set(self: ObjBase, value: int):
        self.controller.write_i8(value, self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, "int: " + doc, offset)


def property_i16(offset: int, doc: str) -> _OffsetProp[int]:
    def _get(self: ObjBase) -> int:
        return self.controller.read_i16(self.base_ptr + offset)

    def _set(self: ObjBase, value: int):
        self.controller.write_i16(value, self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, "int: " + doc, offset)


def property_i32(offset: int, doc: str) -> _OffsetProp[int]:
    def _get(self: ObjBase) -> int:
        return self.controller.read_i32(self.base_ptr + offset)

    def _set(self: ObjBase, value: int):
        self.controller.write_i32(value, self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, "int: " + doc, offset)


def property_i64(offset: int, doc: str) -> _OffsetProp[int]:
    def _get(self: ObjBase) -> int:
        return self.controller.read_i64(self.base_ptr + offset)

    def _set(self: ObjBase, value: int):
        self.controller.write_i64(value, self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, "int: " + doc, offset)


def property_u8(offset: int, doc: str) -> _OffsetProp[int]:
    def _get(self: ObjBase) -> int:
        return self.controller.read_u8(self.base_ptr + offset)

    def _set(self: ObjBase, value: int):
        self.controller.write_u8(value, self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, "int: " + doc, offset)


def property_u16(offset: int, doc: str) -> _OffsetProp[int]:
    def _get(self: ObjBase) -> int:
        return self.controller.read_u16(self.base_ptr + offset)

    def _set(self: ObjBase, value: int):
        self.controller.write_u16(value, self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, "int: " + doc, offset)


def property_u32(offset: int, doc: str) -> _OffsetProp[int]:
    def _get(self: ObjBase) -> int:
        return self.controller.read_u32(self.base_ptr + offset)

    def _set(self: ObjBase, value: int):
        self.controller.write_u32(value, self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, "int: " + doc, offset)


def property_u64(offset: int, doc: str) -> _OffsetProp[int]:
    def _get(self: ObjBase) -> int:
        return self.controller.read_u64(self.base_ptr + offset)

    def _set(self: ObjBase, value: int):
        self.controller.write_u64(value, self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, "int: " + doc, offset)


def property_f32(offset: int, doc: str) -> _OffsetProp[float]:
    def _get(self: ObjBase) -> float:
        return self.controller.read_f32(self.base_ptr + offset)

    def _set(self: ObjBase, value: float):
        self.controller.write_f32(value, self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, "float: " + doc, offset)


def property_f64(offset: int, doc: str) -> _OffsetProp[float]:
    def _get(self: ObjBase) -> float:
        return self.controller.read_f64(self.base_ptr + offset)

    def _set(self: ObjBase, value: float):
        self.controller.write_f64(value, self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, "float: " + doc, offset)


_T_int_enum = TypeVar("_T_int_enum", bound=IntEnum)


def property_int_enum(offset: int, cls: type[_T_int_enum], doc: str) \
        -> OffsetProperty[_T_int_enum, SupportsInt]:
    def _get(self: ObjBase) -> _T_int_enum:
        return cls(self.controller.read_i32(self.base_ptr + offset))

    def _set(self: ObjBase, value: SupportsInt) -> None:
        self.controller.write_i32(int(value), self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, f"{cls.__name__}: {doc}", offset)


_T_obj = TypeVar("_T_obj", bound=ObjBase)


def property_obj(offset: int, cls: type[_T_obj], doc: str) -> _OffsetProp[_T_obj]:
    def _get(self: ObjBase) -> _T_obj:
        return cls(self.controller.read_u32(self.base_ptr + offset), self.controller)

    def _set(self: ObjBase, value: _T_obj) -> None:
        if self.controller != value.controller:
            raise ValueError("cannot assign an object from another controller")
        self.controller.write_u32(value.base_ptr, self.base_ptr + offset)

    return OffsetProperty(_get, _set, None, f"{cls.__name__}: {doc}", offset)


class ObjId(ObjBase):
    """
    ObjNode 对象末尾的(index, rank)对象

    游戏内用于 ObjNode 的识别和储存.
    """

    OBJ_SIZE = 4

    index = property_u16(0, "对象索引")

    rank = property_u16(2, "对象序列号")

    m_id = property_u32(0, "作为 Id 的整体数值")

    def __eq__(self, val: Self | tuple[int, int]) -> bool:
        """
        ObjId 比较相等 与其他 ObjId 比较或与(index, rank)比较

        Args:
            val: 另一个 ObjId 对象或(index, rank)一样的可解包对象
        Returns:
            "表示相同对象"返回 True
        """
        if isinstance(val, ObjId):
            return (self.m_id == val.m_id
                    and self.controller == val.controller)
        index, rank = val
        return self.m_id == ((rank << 16) | index)

    def __ne__(self, val: Self | tuple[int, int]) -> bool:
        return not self.__eq__(val)

    def __str__(self) -> str:
        return f"(index={self.index}, rank={self.rank})"

    def tpl(self) -> tuple[int, int]:
        """
        Returns:
            (index, rank)元组
        """
        return self.index, self.rank


class ObjNode(ObjBase, abc.ABC):
    """
    Plant Zombie 等等, 在 pvz 中由 ObjList 数组进行内存管理的对象

    Attributes:
        id: ObjNode 对象末尾的 ObjId 对象
    """
    __slots__ = ("id",)

    def __init__(self, base_ptr: int, ctler: Controller) -> None:
        ObjBase.__init__(self, base_ptr, ctler)
        self.id = ObjId(base_ptr + self.OBJ_SIZE - 4, ctler)

    OBJ_TYPE: ClassVar[ObjType | None] = None
    """对象的 UUID 类别, 不支持 UUID 的类型为 None"""

    @property
    def uuid(self) -> ObjUuid:
        """
        获取当前位置上对象的 UUID

        只读取共享内存, 不读取游戏内存. 要在之后找回这个对象, 请保存返回值并用 find 查找.
        槽位被复用后, 再次访问此属性会得到新对象的 UUID.
        UUID 不记录所属游戏, 不能拿到另一个游戏中查找.

        Returns:
            当前位置上对象的 UUID, 空闲槽位返回无效 UUID
        Raises:
            NotImplementedError: 对象类型不支持 UUID, 如 Reanimation
        """
        if self.OBJ_TYPE is None:
            raise NotImplementedError(f"{type(self).__name__} does not support UUIDs")
        return self.controller.get_obj_uuid_by_ptr(self.OBJ_TYPE, self.base_ptr)

    ITERATOR_FUNC_ADDRESS: ClassVar[int] = NotImplemented
    """返回 pvz 中迭代对象的函数地址, 必须在所有非抽象子类中赋值"""

    ITERATOR_P_BOARD_REG: ClassVar[str] = "edx"
    """迭代对象函数用于存储 Board 指针的寄存器, reanimation 和粒子系统为 eax, 其他为 edx"""

    m_dead = is_dead = NotImplemented
    """对象是否存活, 必须在所有非抽象子类中赋值"""


_T_node = TypeVar("_T_node", bound=ObjNode)


class ObjList(ObjBase, Sequence[_T_node], abc.ABC):
    """
    游戏中管理各类对象内存的数组, 即函数表中 DataArray 对象

    仅帮助 type hint 用, 请勿直接使用, 而是使用 obj_list 函数构造.
    """
    OBJ_SIZE = 28

    m_max_used_count = max_length = property_u32(4, "最大时对象数")

    m_free_list_head = next_index = property_i32(12, "下一个对象的索引")

    m_size = obj_num = property_i32(16, "当前对象数量")

    m_next_key = next_rank = property_i32(20, "下一个对象的序列号")

    def __len__(self) -> int:
        """
        返回最大时对象数, 与 max_length 相同

        Returns:
            最大时对象数
        """
        return self.controller.read_i32(self.base_ptr + 4)

    def at(self, index: int) -> _T_node:
        """
        返回 index 对应下标的元素

        Args:
            index: 非负索引, 不做任何检查
        Returns:
            对应下标的元素, 不确保存活
        """

    @overload
    def __getitem__(self, index: SupportsIndex) -> _T_node:
        """
        返回 index 对应下标的元素

        Args:
            index: 整数索引, 即支持负数索引
        Returns:
            对应下标的元素, 不确保存活
        Raises:
            IndexError: 若 index 超出范围抛出
        """

    @overload
    def __getitem__(self, index: slice) -> list[_T_node]:
        """
        返回 slice 切片对应的列表

        若在遍历返回值的时候有新对象生成或死亡, 该方法没法动态调整.

        Args:
            index: 切片索引
        Returns:
            对应切片的列表, 不保证其中任何成员存活
        """

    def __getitem__(self, index): ...

    def __invert__(self) -> Iterator[_T_node]:
        """
        迭代所有未回收对象的迭代器, 利用原版函数在迭代过程中动态寻找下一个对象
        
        Returns:
            迭代器, 仅迭代存活对象
        Examples:
            >>> l: ObjList = ...
            >>> for objects in ~l:
            ...     ...  # do something
            迭代l中所有未回收的对象
        """

    @property
    def alive_iterator(self) -> Iterator[_T_node]:
        """与 __invert__() 相同"""
        return ~self

    @overload
    def find(self, uuid: ObjUuid, /) -> _T_node | None:
        """
        通过 UUID 查找对象

        仅支持植物、僵尸、子弹和场地物品列表. 只读取共享内存, 不读取游戏内存.
        不检查 is_dead, 已标记死亡但尚未回收的对象仍会返回.

        Args:
            uuid: 从同一个游戏中保存的 UUID
        Returns:
            对应的未回收对象. UUID 无效、类型不符、对象已回收,
            或列表不属于当前 Board 时返回 None
        """

    @overload
    def find(self, index: SupportsIndex | ObjId, /) -> _T_node | None:
        """
        通过 index 查找对象

        用 SupportsIndex 查找时, 未回收对象返回 T.
        用 ObjId 查找时, 在对应 index 位置对象 rank 相同时返回 T.

        Args:
            index: 整数索引, ObjId 对象或(index, rank)可解包对象
        Returns:
            存在未回收的对应对象返回, 否则返回 None.
        Raises:
            TypeError: index 不是 int 和 ObjId
        Example:
            >>> self.find(-1)
            当前最后一个对象(len(self) - 1)未回收时返回, 否则返回 None
        """

    @overload
    def find(self, idx: int, rank: int, /) -> _T_node | None:
        """
        通过(index, rank)组查找对象

        Args:
            idx: 整数索引
            rank: 序列号
        Returns:
            存在对应对象返回, 否则返回 None.
        Example:
            >>> self.find(1, 1)
            若 idx == 1 的对象的 rank==1, 返回该对象, 否则返回 None
        """

    def find(self, *args): ...

    def reset_stack(self) -> Self:
        """
        清栈.

        在所有对象都被回收时调用. 让本对象之后申请对象从0开始申请

        Returns:
            self
        Raises:
            PvzStatusError: 当有对象未回收时抛出
        """

    @abc.abstractmethod
    def free_all(self) -> Self:  # DataArrayFreeAll会泄露动画对象.
        """
        删除存活的所有对象.

        Returns:
            self
        """

    def set_next_idx(self, *args: int) -> Self:
        """
        设置下 n 个对象的编号, 若下 n 个编号中最大值大于当前最大长度, 会调整最大长度与其相同.

        Args:
            args: 下个对象的编号
        Returns:
            self
        Raises:
            ValueError: args 中有不合法值 或 args 有重复 或 args 所在对象未回收时抛出.
        Examples:
            >>> self.set_next_idx(1)
            让下一个构造的对象在`.id.index == 1`的位置
            >>> self.set_next_idx(1, 3)
            让接下来第一个构造的对象`.id.index == 1`, 第二个`.id.index == 3`
        """


def obj_list(node_cls: type[_T_node]) -> type[ObjList[_T_node]]:
    """
    根据 node_cls 构造对应的 NodeClsObject 的父类

    Args:
        node_cls: ObjNode 的子类
    Returns:
        管理 node_cls 对象的数组的父类
    """

    class _ObjIterator(Iterator):
        def __init__(self, ctler: Controller, _iterate_func_asm):
            self._current_ptr = 0
            self._controller = ctler
            self._iterate_func_asm = _iterate_func_asm

        def __next__(self) -> _T_node:
            self._controller.result_u64 = self._current_ptr
            self._controller.run_code(self._iterate_func_asm)
            if (self._controller.result_u64 >> 32) == 0:
                raise StopIteration
            self._current_ptr = self._controller.result_u32
            return node_cls(self._current_ptr, self._controller)

        def __iter__(self) -> Self:
            return self

    class _ObjListImplement(ObjList, abc.ABC):
        def __init__(self, base_ptr: int, ctler: Controller):
            ObjBase.__init__(self, base_ptr, ctler)
            self._array_base_ptr = ctler.read_u32(base_ptr)
            self._code = f"""
                push esi
                mov esi, [0x6a9ec0]
                mov {node_cls.ITERATOR_P_BOARD_REG}, [esi + 0x768]
                mov esi, {self.controller.result_address}
                call {node_cls.ITERATOR_FUNC_ADDRESS}
                mov [esi + 4], al
                pop esi
                ret"""  # 可恶的reg优化
            self._iterate_func_asm = None

        def at(self, index: int) -> _T_node:
            return node_cls(self._array_base_ptr + node_cls.OBJ_SIZE * index, self.controller)

        def find(self, *args) -> _T_node | None:
            match args:
                case (index, rank):  # index: int; rank: int
                    target = self.at(index)
                    # try:  # unbearable slow...
                    #     target = self[index]
                    # except IndexError:
                    #     return None
                    return target if target.id.rank == rank else None
                case (idx, ):
                    if isinstance(idx, ObjUuid):
                        type_ = node_cls.OBJ_TYPE
                        if type_ is None or idx.type != type_:
                            return None
                        # UUID metadata belongs to the current Board, not a stale array view.
                        if self.controller.get_obj_array_ptr(type_) != self.base_ptr:
                            return None
                        ptr = self.controller.get_obj_base_ptr(idx)
                        return node_cls(ptr, self.controller) if ptr else None
                    if isinstance(idx, SupportsIndex):
                        target = self.at(idx.__index__())
                        return target if target.id.rank != 0 else None
                    if isinstance(idx, ObjId):
                        target = self.at(idx.index)
                        return target if target.id == idx else None
                    raise TypeError("index must be int, ObjId or ObjUuid instance")
                case _:
                    raise ValueError("the function should have 1 or 2 parameters, "
                                     f"not {len(args)} parameters")

        def __getitem__(self, index: SupportsIndex | slice):
            if isinstance(index, SupportsIndex):
                index = index.__index__()
                i = index if index >= 0 else index + len(self)
                if i >= len(self) or i < 0:
                    raise IndexError("sequence index out of range")
                return self.at(i)
            if isinstance(index, slice):
                start, stop, step = index.indices(len(self))
                return [self[i] for i in range(start, stop, step)]
            raise TypeError(f"index must be int or slice, not {type(index).__name__} instance")

        def __invert__(self):
            if self._iterate_func_asm is None:
                self._iterate_func_asm = asm.decode(self._code, self.controller.asm_address)
            return _ObjIterator(self.controller, self._iterate_func_asm)

        def reset_stack(self) -> Self:
            if self.obj_num:
                raise PvzStatusError(
                    f"cannot reset stack when there are still {self.obj_num} objects alive")
            next_idx = self.next_index
            self.next_index = 0
            length = self.max_length
            self.max_length = 0
            while next_idx != length:
                t = self.at(next_idx).id
                next_idx = t.index
                t.index = 0
            return self

        def _assert_size(self, size: int) -> Self:
            if size <= (current_len := self.max_length):
                return self
            if self.next_index == current_len:
                self.next_index = size
            else:
                for it in self:
                    if it.id.index == current_len:
                        it.id.index = size
                        break
            self.max_length = size
            node = self.at(current_len)
            node.id.index = self.next_index
            node.is_dead = True
            for i in range(current_len + 1, size):
                node = self.at(i)
                node.id.index = i - 1
                node.is_dead = True
            self.next_index = size - 1
            return self

        def set_next_idx(self, *args: int) -> Self:
            if min(args) < 0:
                raise ValueError(f"next index should be non-negative, not {min(args)}")
            if len(set(args)) != len(args):
                raise ValueError("values should not repeat")
            for idx in args:
                if self.at(idx).id.rank != 0:
                    raise ValueError(f"object at index {idx} is still unavailable")
            self._assert_size(max(args) + 1)

            # get the "before" of all nodes
            max_length = self.max_length
            before_indices = [-1] * max_length

            next_node_idx = self.next_index
            next_node = self.at(next_node_idx)
            while next_node.id.index != max_length:
                before_indices[next_node.id.index] = next_node_idx
                next_node_idx = next_node.id.index
                next_node = self.at(next_node_idx)

            def _move_to_top(target_idx):
                first_idx = self.next_index
                if first_idx == target_idx:
                    return
                before_idx = before_indices[target_idx]
                next_idx = self.at(target_idx).id.index

                self.next_index = target_idx
                self.at(target_idx).id.index = first_idx
                before_indices[target_idx] = -1
                before_indices[first_idx] = target_idx

                self.at(before_idx).id.index = next_idx
                if next_idx != max_length:
                    before_indices[next_idx] = before_idx

            for idx in reversed(args):
                _move_to_top(idx)

            return self

    return _ObjListImplement


class GameObject(ObjNode, abc.ABC):
    """源码中的游戏对象, 被植物, 僵尸等类共享"""
    m_x = property_i32(0x8, "横坐标")

    m_y = property_i32(0xc, "纵坐标")

    m_width = property_i32(0x10, "判定长度")

    m_height = property_i32(0x14, "判定高度")

    m_visible = property_bool(0x18, "可见时为 True")

    m_row = property_i32(0x1c, "所在行")

    m_render_order = property_i32(0x20, "渲染顺序, 即俗称的图层")
