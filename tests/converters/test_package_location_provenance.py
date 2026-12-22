"""Where a package was fetched from when that was not a registry, carried into the document.

An npm lockfile can install a package straight from git or from a tarball URL. Such a copy is not
the registry release of the same name and version: it may be different bytes, and the payload of a
hijacked dependency typically arrives this way. Published with an unqualified purl, it would be
read as the public registry release, and with the host in repository_url as a registry that does
not exist.

The analyzer states the location in one of two ecosystem-neutral attributes, package_vcs_url and
package_download_url, and the converter publishes each in the purl qualifier the standard defines
for it, as an externalReference, and as a softagram: property. The identity (bom-ref) does not
change, and a merge keeps a location only when every folded element states the same one.
"""
import pytest

from sgraph import SElement, SElementAssociation, SGraph
from sgraph.converters import sbom_cyclonedx_generator

VCS_PROPERTY = 'softagram:packageVcsUrl'
DOWNLOAD_PROPERTY = 'softagram:packageDownloadUrl'
SOURCE_PROPERTY = 'softagram:packageSource'

VCS = 'git+ssh://github.com/acme/setup.git@0123abc'
VCS_QUALIFIER = 'vcs_url=git%2Bssh:%2F%2Fgithub.com%2Facme%2Fsetup.git%400123abc'
TARBALL = 'https://codeload.github.com/acme/setup/tar.gz/0123abc'
TARBALL_QUALIFIER = 'download_url=https:%2F%2Fcodeload.github.com%2Facme%2Fsetup%2Ftar.gz%2F0123abc'


def _add(model, parent, attrs, referrer):
    root = model.createOrGetElementFromPath(f'/Org/External/{parent}')
    elem = SElement(root, 'setup')
    elem.attrs.update({'version': '1.0.0', 'repotype': 'NPM', **attrs})
    SElementAssociation(model.createOrGetElementFromPath(referrer), elem, 'use').initElems()


def components(*attr_sets):
    """The 'setup' rows of a model holding one element per attribute set, each in its own root."""
    model = SGraph(SElement(None, ''))
    for index, attrs in enumerate(attr_sets):
        _add(model, 'NPM' if index == 0 else f'NPM{index}', attrs, f'/Org/repo{index}/src/a.js')
    sbom = sbom_cyclonedx_generator.generate_from_sgraph(model)
    return [c for c in sbom['components'] if c['name'] == 'setup']


def component(attrs):
    found = components(attrs)
    assert len(found) == 1
    return found[0]


def prop(component, name):
    values = [p['value'] for p in component.get('properties', []) if p['name'] == name]
    assert len(values) <= 1
    return values[0] if values else None


class TestAVcsCopy:
    def test_is_qualified_referenced_and_stated(self):
        c = component({'package_vcs_url': VCS})
        assert c['purl'] == f'pkg:npm/setup@1.0.0?{VCS_QUALIFIER}'
        assert c['externalReferences'] == [{'url': VCS, 'type': 'vcs'}]
        assert prop(c, VCS_PROPERTY) == VCS
        assert prop(c, SOURCE_PROPERTY) is None

    def test_keeps_its_identity(self):
        assert component({'package_vcs_url': VCS})['bom-ref'] == 'pkg:npm/setup@1.0.0'

    @pytest.mark.parametrize('url', ['git+https://github.com/a/b.git@1', 'git://github.com/a/b.git',
                                     'hg+https://hg.example.com/a@1', 'git+http://h.example/a'])
    def test_any_vcs_location_spdx_names(self, url):
        assert prop(component({'package_vcs_url': url}), VCS_PROPERTY) == url


class TestADownloadedCopy:
    def test_is_qualified_referenced_and_stated(self):
        c = component({'package_download_url': TARBALL})
        assert c['purl'] == f'pkg:npm/setup@1.0.0?{TARBALL_QUALIFIER}'
        assert c['externalReferences'] == [{'url': TARBALL, 'type': 'distribution'}]
        assert prop(c, DOWNLOAD_PROPERTY) == TARBALL


class TestWhatIsNotPublished:
    @pytest.mark.parametrize('attrs, expected', [
        ({'package_vcs_url': 'git+ssh://git@github.com/a/b.git@1'},
         'git+ssh://github.com/a/b.git@1'),
        ({'package_vcs_url': 'git+https://u:s3cret@h.example/a.git@1'},
         'git+https://h.example/a.git@1'),
        ({'package_download_url': 'https://h.example/a.tgz?token=s3cret#sha1'},
         'https://h.example/a.tgz'),
        ({'package_download_url': 'https://h.example:443/a.tgz'}, 'https://h.example/a.tgz'),
    ], ids=['ssh-user', 'userinfo', 'query-and-fragment', 'default-port'])
    def test_credentials_and_noise_are_dropped(self, attrs, expected):
        c = component(attrs)
        assert expected in {p['value'] for p in c['properties']}
        assert 's3cret' not in str(c) and '//git@' not in str(c) and '//u:' not in str(c)

    @pytest.mark.parametrize('attrs', [
        {'package_vcs_url': ''},
        {'package_vcs_url': 'git+file:///home/user/a.git'},
        {'package_vcs_url': 'https://github.com/a/b.git'},
        {'package_vcs_url': 'github:a/b#1'},
        {'package_vcs_url': 'git+https://a.example\\@b.example/a.git'},
        {'package_download_url': 'file:../a.tgz'},
        {'package_download_url': 'git+https://github.com/a/b.git'},
        {'package_download_url': 'https://h.example/a b.tgz'},
    ])
    def test_a_value_that_is_not_such_a_url_is_unknown(self, attrs):
        c = component(attrs)
        assert c['purl'] == 'pkg:npm/setup@1.0.0'
        assert 'externalReferences' not in c
        assert prop(c, VCS_PROPERTY) is None and prop(c, DOWNLOAD_PROPERTY) is None


def test_every_known_location_is_a_qualifier_in_key_order():
    c = component({'package_source': 'https://npm.internal.example', 'package_vcs_url': VCS,
                   'package_download_url': TARBALL})
    assert c['purl'] == ('pkg:npm/setup@1.0.0?' + TARBALL_QUALIFIER
                         + '&repository_url=https:%2F%2Fnpm.internal.example&' + VCS_QUALIFIER)


def test_the_default_registry_is_still_omitted_beside_a_location():
    c = component({'package_source': 'https://registry.npmjs.org', 'package_vcs_url': VCS})
    assert c['purl'] == f'pkg:npm/setup@1.0.0?{VCS_QUALIFIER}'


class TestAMerge:
    def test_agreement_survives(self):
        [c] = components({'package_vcs_url': VCS}, {'package_vcs_url': VCS})
        assert c['purl'] == f'pkg:npm/setup@1.0.0?{VCS_QUALIFIER}'
        assert c['externalReferences'] == [{'url': VCS, 'type': 'vcs'}]

    @pytest.mark.parametrize('first, second', [
        ({'package_vcs_url': VCS}, {}),
        ({}, {'package_vcs_url': VCS}),
        ({'package_vcs_url': VCS}, {'package_vcs_url': 'git+ssh://github.com/acme/setup.git@ff'}),
        ({'package_download_url': TARBALL}, {}),
    ], ids=['silent-second', 'silent-first', 'two-revisions', 'download'])
    def test_a_disagreement_drops_the_location_rather_than_choosing(self, first, second):
        [c] = components(first, second)
        assert c['purl'] == 'pkg:npm/setup@1.0.0'
        assert not c.get('externalReferences')
        assert prop(c, VCS_PROPERTY) is None and prop(c, DOWNLOAD_PROPERTY) is None

    def test_each_fact_is_judged_on_its_own(self):
        source = 'https://npm.internal.example'
        [c] = components({'package_source': source, 'package_vcs_url': VCS},
                         {'package_source': source})
        assert c['purl'] == 'pkg:npm/setup@1.0.0?repository_url=https:%2F%2Fnpm.internal.example'
        assert prop(c, SOURCE_PROPERTY) == source and prop(c, VCS_PROPERTY) is None
