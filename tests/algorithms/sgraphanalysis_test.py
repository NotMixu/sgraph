from sgraph import SElement, SElementAssociation, SGraph
from sgraph.algorithms.sgraphanalysis import SGraphAnalysis


def _element(model, path, element_type):
    element = model.createOrGetElementFromPath(path)
    element.setType(element_type)
    return element


def _connect(from_element, to_element, deptype, attrs=None):
    SElementAssociation(from_element, to_element, deptype, attrs or {}).initElems()


def _model_with_overridden_method(subclass_count):
    model = SGraph(SElement(None, ''))
    base = _element(model, '/p/base.py/Base', 'class')
    method = _element(model, '/p/base.py/Base/run', 'function')
    for i in range(subclass_count):
        subclass = _element(model, f'/p/sub.py/Sub{i}', 'class')
        _element(model, f'/p/sub.py/Sub{i}/run', 'function')
        _connect(subclass, base, 'inherits')
    return model, method


def _dynamic_associations(element):
    return [a for a in element.outgoing if a.deptype.startswith('dynamic_')]


def test_dynamic_dependencies_are_all_created_in_order_of_discovery():
    padding = []
    for run in range(3):
        padding.append([SElement(None, str(i)) for i in range(run * 997)])
        model, method = _model_with_overridden_method(60)
        callers = [_element(model, f'/p/use.py/use{i}', 'function') for i in range(60)]
        for caller in callers:
            _connect(caller, method, 'func_ref')

        SGraphAnalysis.generate_dynamic_dependencies(model)

        targets = [f'/p/sub.py/Sub{i}/run' for i in range(60)]
        created = [[a.toElement.getPath() for a in _dynamic_associations(c)] for c in callers]
        assert sum(map(len, created)) == 3600
        assert created == [targets] * 60


def test_existing_dynamic_dependency_is_not_duplicated():
    model, method = _model_with_overridden_method(1)
    caller = _element(model, '/p/use.py/use', 'function')
    _connect(caller, method, 'func_ref')
    _connect(caller, model.createOrGetElementFromPath('/p/sub.py/Sub0/run'), 'dynamic_func_ref')

    SGraphAnalysis.generate_dynamic_dependencies(model)

    assert len(_dynamic_associations(caller)) == 1


def test_last_of_equal_dynamic_dependencies_wins():
    model, method = _model_with_overridden_method(1)
    caller = _element(model, '/p/use.py/use', 'function')
    _connect(caller, method, 'func_ref', {'line': 1})
    _connect(caller, method, 'func_ref', {'line': 2})

    SGraphAnalysis.generate_dynamic_dependencies(model)

    assert [a.attrs for a in _dynamic_associations(caller)] == [{'line': 2}]


def test_dynamic_dependencies_differing_in_compare_status_are_both_kept():
    model, method = _model_with_overridden_method(1)
    caller = _element(model, '/p/use.py/use', 'function')
    _connect(caller, method, 'func_ref', {'compare': 'added'})
    _connect(caller, method, 'func_ref', {'compare': 'removed'})

    SGraphAnalysis.generate_dynamic_dependencies(model)

    assert [a.attrs['compare'] for a in _dynamic_associations(caller)] == ['added', 'removed']
