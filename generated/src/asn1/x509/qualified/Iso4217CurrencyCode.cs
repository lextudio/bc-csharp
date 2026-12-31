namespace Org.BouncyCastle.Asn1.X509.Qualified;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1PrintableString = Org.BouncyCastle.Asn1.Asn1PrintableString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>The Iso4217CurrencyCode object.</summary>
/// <remarks>
/// <code>
/// Iso4217CurrencyCode  ::=  CHOICE {
///       alphabetic              PrintableString (SIZE 3), --Recommended
///       numeric              INTEGER (1..999) }
/// -- Alphabetic or numeric currency code as defined in ISO 4217
/// -- It is recommended that the Alphabetic form is used
/// </code>
/// </remarks>
public partial class Iso4217CurrencyCode : Asn1Encodable, IAsn1Choice {
	internal readonly int ALPHABETIC_MAXSIZE = 3;

	internal readonly int NUMERIC_MINSIZE = 1;

	internal readonly int NUMERIC_MAXSIZE = 999;

	internal Asn1Encodable obj;

	internal int numeric;

	public static Iso4217CurrencyCode GetInstance(object obj) {
		if (obj == null || obj is Iso4217CurrencyCode) {
			return (Iso4217CurrencyCode)obj;
		}
		if (obj is DerInteger) {
			DerInteger numericobj = DerInteger.GetInstance(obj);
			int numeric = numericobj.IntValueExact;
			return new Iso4217CurrencyCode(numeric);
		}
		else if (obj is Asn1PrintableString) {
			Asn1PrintableString alphabetic = Asn1PrintableString.GetInstance(obj);
			return new Iso4217CurrencyCode(alphabetic.String);
		}
		throw new System.ArgumentException("unknown object in getInstance");
	}

	public Iso4217CurrencyCode(int numeric) {
		if (numeric > NUMERIC_MAXSIZE || numeric < NUMERIC_MINSIZE) {
			throw new System.ArgumentException("wrong size in numeric code : not in (" + NUMERIC_MINSIZE + ".." + NUMERIC_MAXSIZE + ")");
		}
		obj = DerInteger.ValueOf(numeric);
	}

	public Iso4217CurrencyCode(string alphabetic) {
		if (alphabetic.Length > ALPHABETIC_MAXSIZE) {
			throw new System.ArgumentException("wrong size in alphabetic code : max size is " + ALPHABETIC_MAXSIZE);
		}
		obj = new DerPrintableString(alphabetic);
	}

	public virtual bool IsAlphabetic {
		get {
			return obj is Asn1PrintableString;
		}
	}

	public virtual string Alphabetic {
		get {
			return ((Asn1PrintableString)obj).String;
		}
	}

	public virtual int Numeric {
		get {
			return ((DerInteger)obj).IntValueExact;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return obj.ToAsn1Object();
	}
}
