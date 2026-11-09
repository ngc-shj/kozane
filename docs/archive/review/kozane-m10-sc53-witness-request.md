# SC53: request to seasalp's operators (draft)

A draft for the owner to send to the operators of the seasalp Sigsum log,
through the contact that
[seasalp.md](https://git.glasklar.is/glasklar/services/sigsum-logs/-/blob/main/instances/seasalp.md)
lists. Nothing here has been sent. Edit freely before sending.

---

Subject: An independent witness for seasalp

Hello,

I maintain Kozane (https://github.com/ngc-shj/kozane), an open-source VPN
and HTTPS gateway on seL4. From its next release, every policy bundle and
every release it accepts must carry a Sigsum proof under the named policy
`sigsum-generic-2025-1`. The submissions come from the domain `jpng.jp`, and
there are a few a day at most.

The policy works well for us. One property concerns us: as your
announcement of the named policies says, both logs and all three
witnesses share one parent organisation. A single legal order, or a single
compromise of that organisation, could therefore show one of our gateways
a tree that nobody else sees. Our monitor would catch that only after the
fact.

Could you tell us:

1. Whether any witness outside the Glasklar/Mullvad group cosigns seasalp
   today, or is planned to, and under which name and key.
2. Whether you would add such a witness to seasalp's configuration if one
   were offered. We could operate one ourselves, or ask a third party, and
   would follow whatever requirements you set for witness operators.
3. Whether a later named policy is expected to include witnesses from
   more than one organisation. If so, we would move to it rather than pin
   a policy of our own.

Our use and its limits are described in the project's M10 plan
(docs/archive/review/kozane-m10-transparency-plan.md, residual RM10-3).

Thank you for running the log.

<owner's name>
