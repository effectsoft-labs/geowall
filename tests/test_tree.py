import unittest

from geowall.tree import CHECKED, PARTIAL, UNCHECKED, SelectionTree


def group(tree, label):
    return next(g for g in tree.groups if g.label == label)


class TreeTest(unittest.TestCase):
    def setUp(self):
        self.tree = SelectionTree(["se", "no", "de", "cn", "jp", "us", "eu", "zz"])

    def test_grouping_and_order(self):
        labels = [g.label for g in self.tree.groups]
        self.assertEqual(labels, ["Asia", "Europe", "North America", "Other"])
        self.assertEqual([c.code for c in group(self.tree, "Europe").children], ["de", "no", "se"])

    def test_select_continent_then_deselect_country(self):
        eu = group(self.tree, "Europe")
        self.tree.toggle(eu)
        self.assertEqual(self.tree.state(eu), CHECKED)
        se = next(c for c in eu.children if c.code == "se")
        self.tree.toggle(se)
        self.assertEqual(self.tree.state(eu), PARTIAL)
        self.assertEqual(self.tree.selected_codes(), ["de", "no"])
        # toggling a partial group selects everything again
        self.tree.toggle(eu)
        self.assertEqual(self.tree.state(eu), CHECKED)
        self.tree.toggle(eu)
        self.assertEqual(self.tree.state(eu), UNCHECKED)
        self.assertEqual(self.tree.selected_codes(), [])

    def test_rows_respect_expansion_and_search(self):
        self.assertEqual(len(self.tree.rows()), 4)  # collapsed groups only
        group(self.tree, "Europe").expanded = True
        self.assertEqual(len(self.tree.rows()), 7)
        rows = self.tree.rows("swe")
        self.assertEqual([(d, n.label) for d, n in rows], [(0, "Europe"), (1, "Sweden")])
        self.assertEqual([n.label for _, n in self.tree.rows("jp")], ["Asia", "Japan"])
        self.assertEqual(len(self.tree.rows("asia")), 3)

    def test_selected_unknown_code_is_kept(self):
        t = SelectionTree(["se"], selected=["xx"])
        self.assertIn("xx", t.selected_codes())
        self.assertEqual(group(t, "Other").children[0].code, "xx")

    def test_zz_is_never_offered_or_selected(self):
        other = group(self.tree, "Other")
        self.assertEqual([c.code for c in other.children], ["eu"])
        self.tree.toggle(other)
        self.assertEqual(self.tree.selected_codes(), ["eu"])
        self.assertEqual(SelectionTree(["se"], selected=["zz", "se"]).selected_codes(), ["se"])

    def test_parent(self):
        eu = group(self.tree, "Europe")
        self.assertIs(self.tree.parent(eu.children[0]), eu)
        self.assertIsNone(self.tree.parent(eu))


if __name__ == "__main__":
    unittest.main()
