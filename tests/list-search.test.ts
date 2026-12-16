import assert from 'node:assert/strict';
import test from 'node:test';

import {
  filterListSearchIndex,
  listSearchResultsArePending,
  normalizeListSearch,
} from '../src/list-search.ts';

test('bulk actions wait while deferred results belong to an older query', () => {
  assert.equal(listSearchResultsArePending('prod', ''), true);
  assert.equal(listSearchResultsArePending('production', 'prod'), true);
  assert.equal(listSearchResultsArePending(' Production ', 'production'), false);
});

test('indexed search normalizes multi-word queries and preserves the unfiltered list', () => {
  const items = [{ id: 'one' }, { id: 'two' }, { id: 'three' }];
  const index = [
    { item: items[0], text: 'production server ssh' },
    { item: items[1], text: 'server production' },
    { item: items[2], text: 'production server rdp' },
  ];

  const query = normalizeListSearch('  Production Server  ');
  assert.equal(query, 'production server');
  assert.equal(filterListSearchIndex(items, index, ''), items);
  assert.deepEqual(filterListSearchIndex(items, index, query), [items[0], items[2]]);
});
