# Comparison harness: command dispatch. `python -m comparison` runs main().

import os
import sys

from comparison_support import ComparisonError, enter_working_directory
from comparison.cli import main_normalize, main_parser
from comparison.common import private_dir, write_json, write_private
from comparison.report import report_command, report_rate, report_write
from comparison.run import run_command
from comparison.score import score_adhoc, score_markdown, score_run
from comparison.selftest import selftest_main


def main_score(options):
    if options.run:
        result = score_run(os.path.abspath(options.run), options.seed, options.score_hours)
        output = os.path.abspath(options.output or options.run)
    else:
        if not options.left or not options.target:
            raise ComparisonError('score needs --run, or --left (and optionally --right) with --target')
        result = score_adhoc(options)
        if not options.output:
            raise ComparisonError('ad hoc score needs --output')
        output = os.path.abspath(options.output)
    private_dir(output)
    write_json(os.path.join(output, 'score.json'), result, exclusive=False)
    write_private(os.path.join(output, 'score.md'), score_markdown(result).encode(), exclusive=False)
    if options.run and os.path.abspath(output) == os.path.abspath(options.run):
        report_write(output, options.seed)
    for comparison in result['comparisons'][:50]:
        print('%s vs %s: matched %d, only left %d %s, only right %d %s' % (
            comparison['left'], comparison['right'], comparison['matched'], len(comparison['only_left']),
            comparison['only_left_by_hint'], len(comparison['only_right']), comparison['only_right_by_hint']))
    for quality in result['quality']:
        overall = quality['overall']
        print('%s: TP %d FN %d FP-neg %d unlabeled %d unknown %d recall %s precision %s' % (
            quality['name'], overall['true_positive'], overall['false_negative'], overall['false_positive_on_negative'],
            overall['unlabeled_findings'], overall['unknown_findings'], report_rate(overall['recall']),
            report_rate(overall['precision_strict'])))
    print('wrote %s' % os.path.join(output, 'score.md'), file=sys.stderr)
    return 0


def main(arguments):
    if not hasattr(os, 'wait4'):
        print('compare: the comparison harness needs Unix wait4 and process groups', file=sys.stderr)
        return 1
    enter_working_directory()
    parser = main_parser()
    options = parser.parse_args(arguments)
    try:
        if options.command == 'run':
            main_normalize(options)
            return run_command(options)
        if options.command == 'score':
            return main_score(options)
        if options.command == 'report':
            return report_command(options)
        if options.command == 'self-test':
            return selftest_main()
        parser.print_usage(sys.stderr)
        return 2
    except ComparisonError as error:
        print('compare: %s' % error, file=sys.stderr)
        return 1
