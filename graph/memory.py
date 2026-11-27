"""Gang memory: what FraudLens has already confirmed.

Every HIGH / VERY_HIGH verdict is written back here: the number, the payment IDs
(UPI IDs, links) in its reports, and the phone (IMEI) it was used on. Later cases
read this memory, so a gang's NEW SIM can be caught from its first report even
when the citizen's note has no UPI ID at all (same phone as a confirmed scam SIM).
"""
from __future__ import annotations


class GangMemory:
    def __init__(self):
        self.numbers: dict[str, dict] = {}          # number -> {"tier", "report_id"}
        self.payment_ids: dict[str, str] = {}       # upi/url -> number that confirmed it
        self.imeis: dict[str, list[str]] = {}       # imei -> confirmed numbers on that phone

    def record(self, number: str, tier: str, report_id: str, profile: dict, net: dict) -> None:
        self.numbers[number] = {"tier": tier, "report_id": report_id}
        for pid in profile.get("own_payment_ids", []):
            self.payment_ids.setdefault(pid, number)
        if net.get("available"):
            nums = self.imeis.setdefault(net["imei"], [])
            if number not in nums:
                nums.append(number)

    def lookup(self, number: str, profile: dict, net: dict) -> dict:
        confirmed_pids = [p for p in profile.get("own_payment_ids", []) if p in self.payment_ids
                          and self.payment_ids[p] != number]
        same_phone = []
        if net.get("available"):
            same_phone = [n for n in self.imeis.get(net["imei"], []) if n != number]
        return {
            "already_confirmed": number in self.numbers,
            "confirmed_payment_ids": confirmed_pids,
            "same_phone_as_confirmed": same_phone,
        }
