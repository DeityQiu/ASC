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


class LoopType(metaclass=MakeProperties):
    _set_is_pretest = _set_is_posttest = _set_is_endless = None
    _get_is_pretest = _get_is_posttest = _get_is_endless = None

    def copy(self):
        res = LoopType()
        for key, value in self.__dict__.items():
            setattr(res, key, value)
        return res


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
        self.follow = {'if': None, 'loop': None, 'switch': None}
        self.looptype = LoopType()
        self.type = NodeType()
        self.in_catch = False
        self.interval = None
        self.startloop = False
        self.latch = None
        self.loop_nodes = []

    def __hash__(self):
        try:
            return self._uid
        except AttributeError:
            # subclass that skipped Node.__init__
            self._uid = next(_node_ids)
            return self._uid

    def copy_from(self, node):
        self.num = node.num
        self.looptype = node.looptype.copy()
        self.interval = node.interval
        self.startloop = node.startloop
        self.type = node.type.copy()
        self.follow = node.follow.copy()
        self.latch = node.latch
        self.loop_nodes = node.loop_nodes
        self.in_catch = node.in_catch

    def update_attribute_with(self, n_map):
        self.latch = n_map.get(self.latch, self.latch)
        for follow_type, value in self.follow.items():
            self.follow[follow_type] = n_map.get(value, value)
        # de-duplicate but keep the existing order
        self.loop_nodes = list(
            dict.fromkeys(n_map.get(n, n) for n in self.loop_nodes)
        )

    def get_head(self):
        return self

    def get_end(self):
        return self

    def __repr__(self):
        return '%s' % self


class Interval:
    def __init__(self, head):
        # numbered like a Node: intervals nest inside other intervals' content
        # sets, and compute_end depends on that set's iteration order
        self._uid = next(_node_ids)
        self.name = 'Interval-%s' % head.name
        self.content = {head}
        self.end = None
        self.head = head
        self.in_catch = head.in_catch
        head.interval = self

    def __hash__(self):
        return self._uid

    def __contains__(self, item):
        # If the interval contains nodes, check if the item is one of them
        if item in self.content:
            return True
        # If the interval contains intervals, we need to check them
        return any(
            item in node for node in self.content if isinstance(node, Interval)
        )

    def add_node(self, node):
        if node in self.content:
            return False
        self.content.add(node)
        node.interval = self
        return True

    def compute_end(self, graph):
        for node in self.content:
            for suc in graph.sucs(node):
                if suc not in self.content:
                    self.end = node
        self.end = self.end or self.head

    def get_end(self):
        return self.end.get_end()

    def get_head(self):
        return self.head.get_head()

    def __len__(self):
        return len(self.content)

    def __repr__(self):
        return '{}({})'.format(self.name, self.content)
