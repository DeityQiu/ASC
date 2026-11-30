# This file is part of Androguard.
#
# Copyright (c) 2012 Geoffroy Gueguen <geoffroy.gueguen@gmail.com>
# All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS-IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.


import itertools

class MakeProperties(type):
    def __init__(cls, name, bases, dct):

        def _wrap_set(names, name):

            def fun(self, value):
                for field in names:
                    self.__dict__[field] = (name == field) and value

            return fun

        def _wrap_get(name):

            def fun(self):
                return self.__dict__[name]

            return fun

        super().__init__(name, bases, dct)
        attrs = []
        prefixes = ('_get_', '_set_')
        for key in list(dct.keys()):
            for prefix in prefixes:
                if key.startswith(prefix):
                    attrs.append(key[4:])
                    delattr(cls, key)
        for attr in attrs:
            setattr(
                cls,
                attr[1:],
                property(_wrap_get(attr), _wrap_set(attrs, attr)),
            )
        cls._attrs = attrs

    def __call__(cls, *args, **kwds):
        obj = super().__call__(*args, **kwds)
        for attr in cls._attrs:
            obj.__dict__[attr] = False
        return obj


class NodeType(metaclass=MakeProperties):
    _set_is_cond = _set_is_switch = _set_is_stmt = None
    _get_is_cond = _get_is_switch = _get_is_stmt = None
    _set_is_return = _set_is_throw = None
    _get_is_return = _get_is_throw = None

    def copy(self):
        res = NodeType()
        for key, value in self.__dict__.items():
            setattr(res, key, value)
        return res


# Nodes are kept in sets whose iteration order decides edge order and with it
# the shape of the generated source. The default identity hash is a memory
# address, so that order changed from run to run and the same method could
# decompile differently each time. Numbering nodes in creation order makes
# the hash, and therefore the output, reproducible.
_node_ids = itertools.count()


def reset_node_ids() -> None:
    """Restart node numbering; called once per method so a method's output
    does not depend on what was decompiled before it."""
    global _node_ids
    _node_ids = itertools.count()


class Node:
    def __init__(self, name):
        self._uid = next(_node_ids)
        self.name = name
        self.num = 0
        self.type = NodeType()
        self.in_catch = False

    def __hash__(self):
        try:
            return self._uid
        except AttributeError:
            # subclass that skipped Node.__init__
            self._uid = next(_node_ids)
            return self._uid

    def copy_from(self, node):
        self.num = node.num
        self.type = node.type.copy()
        self.in_catch = node.in_catch

    def update_attribute_with(self, n_map):
        """Nodes were replaced (n_map: old -> new): a node that refers to
        others (the branches of a condition, the cases of a switch) follows."""

    def __repr__(self):
        return '%s' % self
