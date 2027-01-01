import frappe
from frappe import format
from frappe.tests import IntegrationTestCase
from frappe.translate import print_language


class TestFormatter(IntegrationTestCase):
	def test_currency_formatting(self):
		df = frappe._dict({"fieldname": "amount", "fieldtype": "Currency", "options": "currency"})

		doc = frappe._dict({"amount": 5})
		frappe.db.set_default("currency", "INR")

		# if currency field is not passed then default currency should be used.
		self.assertEqual(format(100000, df, doc, format="#,###.##"), "₹ 100,000.00")

		doc.currency = "USD"
		self.assertEqual(format(100000, df, doc, format="#,###.##"), "$ 100,000.00")

		frappe.db.set_default("currency", None)

	def test_link_to_a_translated_doctype(self):
		with print_language("de"):
			self.assertEqual(format("Male", {"fieldtype": "Link", "options": "Gender"}), "Männlich")
			# the name of a record of any other DocType is never translated
			self.assertEqual(format("Male", {"fieldtype": "Link", "options": "User"}), "Male")
			# nor of a DocType that is not on the site
			self.assertEqual(format("Male", {"fieldtype": "Link", "options": "Missing DocType"}), "Male")

	def test_link_to_a_translated_doctype_uses_the_doctype_as_context(self):
		translation = frappe.get_doc(
			doctype="Translation",
			language="de",
			source_text="Male",
			translated_text="Herr",
			context="Salutation",
		).insert()
		self.addCleanup(translation.delete)

		salutation = {"fieldtype": "Link", "options": "Salutation"}
		with_titles = frappe._dict(__link_titles={"Salutation::1": "Male"})
		with print_language("de"):
			self.assertEqual(format("Male", salutation), "Herr")
			self.assertEqual(format("1", salutation, with_titles), "Herr")
			# without a translation for the DocType the plain one is used
			self.assertEqual(format("Male", {"fieldtype": "Link", "options": "Gender"}), "Männlich")
