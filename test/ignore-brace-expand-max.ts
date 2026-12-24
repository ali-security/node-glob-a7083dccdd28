// GHSA-qxr8-q827-836c
// ignore patterns must get the same braceExpandMax limit as
// regular patterns, and the root used for absolute ignore patterns
// must not be brace-expanded.

import { Minimatch } from 'minimatch'
import { PathScurryPosix } from 'path-scurry'
import t from 'tap'
import { glob, globSync, Ignore } from '../src/index.js'

// 14 '**/..' groups -> 2^14 = 16384 rows, over the 10_000 limit
const payload = Array.from({ length: 14 })
  .map((_, i) => `**/../x${i}/y${i}`)
  .join('/')

// minimatch only rejects '**/..' amplification past braceExpandMax
// with a RangeError when it carries the CVE-2026-118764 fix. Without
// that, neither patterns nor ignores are rejected, so only check that
// ignores are rejected like patterns when the installed minimatch
// enforces the limit.
const noAmplificationLimit =
  'installed minimatch does not limit **/.. expansion'
const mmRejectsAmplification = (() => {
  try {
    new Minimatch('**/../a/b/**/../c/d', {
      optimizationLevel: 2,
      braceExpandMax: 2,
    })
    return false
  } catch (er) {
    return er instanceof RangeError
  }
})()

t.test(
  'amplified ignore pattern is rejected like a pattern',
  { skip: !mmRejectsAmplification && noAmplificationLimit },
  async t => {
    t.throws(() => globSync(payload, { cwd: '/p', platform: 'linux' }), {
      name: 'RangeError',
    })
    const start = performance.now()
    t.throws(() => new Ignore([payload], { platform: 'linux' }), {
      name: 'RangeError',
    })
    t.throws(
      () =>
        globSync('*', { cwd: '/p', ignore: [payload], platform: 'linux' }),
      { name: 'RangeError' },
    )
    await t.rejects(
      glob('*', { cwd: '/p', ignore: [payload], platform: 'linux' }),
      { name: 'RangeError' },
    )
    t.ok(performance.now() - start < 1000, 'rejected quickly')
  },
)

t.test('ignore minimatch options carry braceExpandMax', t => {
  t.equal(
    new Ignore([], { platform: 'linux' }).mmopts.braceExpandMax,
    10_000,
  )
  t.equal(
    new Ignore([], { platform: 'linux', braceExpandMax: 10 }).mmopts
      .braceExpandMax,
    10,
  )
  t.end()
})

t.test('brace-expanded ignore is limited to 10_000 by default', t => {
  // 5^6 = 15625 brace expansions
  const braces = '{a,b,c,d,e}'.repeat(6)
  const ign = new Ignore([braces], { platform: 'linux' })
  t.ok(ign.relative.length <= 10_000)
  t.end()
})

t.test('user-supplied braceExpandMax is honored for ignore', t => {
  const ign = new Ignore(['{a,b,c,d,e}'.repeat(3)], {
    platform: 'linux',
    braceExpandMax: 10,
  })
  t.ok(ign.relative.length <= 10)
  t.end()
})

t.test('braces in root are literal for absolute ignores', t => {
  // absolute ignore patterns are not joined onto `root` in this version,
  // so the root can never be brace-expanded into extra ignore matchers.
  const cwd = new PathScurryPosix('/root{7,8}').cwd
  const ign = new Ignore(['/skip.log'], {
    platform: 'linux',
    root: '/root{7,8}',
  })
  t.equal(ign.absolute.length, 1)
  t.equal(ign.ignored(cwd.resolve('/root7/skip.log')), false)
  t.equal(ign.ignored(cwd.resolve('/root8/skip.log')), false)
  t.end()
})
