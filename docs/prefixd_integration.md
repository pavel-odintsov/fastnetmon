# prefixd integration

FastNetMon can hand its bans to [prefixd](https://github.com/lance0/prefixd), an open source controller which turns them into BGP FlowSpec rules. FastNetMon detects the attack and runs prefixd's notify script. prefixd checks the ban against your playbooks and limits, announces a rule through rustbgpd or GoBGP, and withdraws it on unban.

No change to FastNetMon is needed: the integration uses the standard `notify_script_path` option.

## Do you need it?

Often not. FastNetMon can announce a blackhole route by itself with the [GoBGP](https://fastnetmon.com/docs/gobgp-integration/), [ExaBGP](https://fastnetmon.com/docs/exabgp_integration/) or [rustbgpd](rustbgpd_integration.md) action, and that needs no second system.

| | FastNetMon's own blackhole | FastNetMon with prefixd |
|---|---|---|
| During an attack | All traffic to the address is dropped. The address is offline, but your links and other customers are protected | A rule can limit only part of the traffic, for example UDP, so the address can stay reachable |
| What you run | FastNetMon and a BGP daemon | Also prefixd and PostgreSQL |
| What the router needs | Blackhole routes | FlowSpec support |
| What decides | FastNetMon's thresholds | The same thresholds, then your playbooks, limits, safelist and customer list |

Use the direct blackhole when attacks are rare, when losing one address for a while is acceptable, or when floods fill your upstream links. A rule on your own router can't free a link which is already full.

Consider prefixd when the attacked address must stay up, when customers need different responses, or when you need a record of who added and removed each rule.

## Try it without a router

The [starter kit](https://github.com/lance0/prefixd/blob/main/docs/tutorials/fastnetmon-starter.md) runs FastNetMon Community and prefixd with Docker Compose. It sends NetFlow records which describe a flood, and shows the ban, the rule prefixd chose and the withdrawal. It runs in dry-run mode, so nothing is sent to a router.

## Connect an existing FastNetMon

1. Install prefixd and describe your customers and playbooks. prefixd creates no rule for an address which isn't in its customer list. Start in dry-run mode.
2. Install `prefixd-fastnetmon.sh` on the FastNetMon host, with `bash`, `curl` and `jq`. Create a token which can only post events as `fastnetmon`. The [FastNetMon guide](https://github.com/lance0/prefixd/blob/main/docs/how-to/detectors/fastnetmon.md#installation) has the commands.
3. Point FastNetMon to the script in `/etc/fastnetmon.conf`, and restart it:

   ```
   notify_script_path = /usr/local/bin/prefixd-fastnetmon.sh
   ```

4. Turn off FastNetMon's own BGP actions. The two must never write to the same BGP daemon:

   ```
   gobgp = off
   exabgp = off
   rustbgpd = off
   ```

   Do not take a direct blackhole away from a production network before the new path has been tested.

5. Compare the dry-run rules with your attacks, then switch prefixd to enforced mode and check on the router that the rules are installed.

### Long attacks

FastNetMon Community reports an attack once and then stays silent until the ban ends. prefixd can keep the rule for that time: with `reports_end: true` for `fastnetmon`, which new installs have, it renews a FlowSpec rule until the unban arrives. The unban withdraws the rule.

If no unban arrives, renewal stops by itself at a time limit you can set. prefixd can send an alert before that happens, and another when an attack has no rule. See [long attacks](https://github.com/lance0/prefixd/blob/main/docs/how-to/detectors/fastnetmon.md#long-attacks) in the guide.

### Notice a stopped collector

The notify script runs only when an attack starts or ends, so silence can also mean that FastNetMon has stopped. An optional [heartbeat sender](https://github.com/lance0/prefixd/blob/main/docs/how-to/detectors/fastnetmon.md#community-heartbeats) reports from the FastNetMon host, and prefixd warns when the reports stop.

## Limits

- The script sends no destination ports. Unless the script recognizes a UDP amplification attack by its source port, a rule for a UDP flood covers all UDP traffic to the address, also the good part. Choose the rate with that in mind. For the same reason prefixd limits such a flood and refuses to drop all UDP or TCP.
- FastNetMon Community reports single hosts, so prefixd gets no alert for an attack spread over a whole network.
- FastNetMon doesn't repeat a notification. The script keeps trying for some minutes when prefixd can't be reached; after that, the report is lost.

## More

The [FastNetMon guide](https://github.com/lance0/prefixd/blob/main/docs/how-to/detectors/fastnetmon.md) in the prefixd repository lists the tested versions, all settings and troubleshooting steps. It is kept up to date with each prefixd release.

Please report problems with the script or prefixd in the [prefixd repository](https://github.com/lance0/prefixd/issues).
