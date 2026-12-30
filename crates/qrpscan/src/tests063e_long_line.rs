//! A long line with many generator calls: each call held a copy of the line, 3.3 GB for the 160 KB
//! line of tests/test_rng_source.py (test_hostile_lines_finish, php-calls).

#[test]
fn e_a_call_holds_its_excerpt_and_not_the_line() {
    let hits = crate::randomness::php(&format!("<?php\n{}\n", "rand(); ".repeat(2000)));
    assert_eq!(hits.len(), 2000);
    assert!(hits.iter().all(|h| h.1.chars().count() == 200));
}

#[test]
fn e_a_short_line_is_quoted_as_before() {
    let hits = crate::randomness::php("<?php\n  $x = rand();  \n");
    assert_eq!(hits.iter().map(|h| h.1.as_str()).collect::<Vec<_>>(), ["$x = rand();"]);
}
