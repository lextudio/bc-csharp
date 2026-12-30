namespace Org.BouncyCastle.Asn1.IsisMtt.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1PrintableString = Org.BouncyCastle.Asn1.Asn1PrintableString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * Monetary limit for transactions. The QcEuMonetaryLimit QC statement MUST be
 * used in new certificates in place of the extension/attribute MonetaryLimit
 * since January 1, 2004. For the sake of backward compatibility with
 * certificates already in use, components SHOULD support MonetaryLimit (as well
 * as QcEuLimitValue).
 * <p>
 * Indicates a monetary limit within which the certificate holder is authorized
 * to act. (This value DOES NOT express a limit on the liability of the
 * certification authority).
 * <pre>
 *    MonetaryLimitSyntax ::= SEQUENCE
 *    {
 *      currency PrintableString (SIZE(3)),
 *      amount INTEGER,
 *      exponent INTEGER
 *    }
 * </pre>
 * <p>
 * currency must be the ISO code.
 * <p>
 * value = amount�10*exponent
 */
public partial class MonetaryLimit : Asn1Encodable {
	internal Asn1PrintableString currency;

	internal DerInteger amount;

	internal DerInteger exponent;

	public static MonetaryLimit GetInstance(object obj) {
		if (obj == null || obj is MonetaryLimit) {
			return (MonetaryLimit)obj;
		}
		if (obj is Asn1Sequence) {
			return new MonetaryLimit(Asn1Sequence.GetInstance(obj));
		}
		throw new System.ArgumentException("unknown object in getInstance");
	}

	private MonetaryLimit(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.GetObjects();
		currency = Asn1PrintableString.GetInstance(e.NextElement());
		amount = DerInteger.GetInstance(e.NextElement());
		exponent = DerInteger.GetInstance(e.NextElement());
	}

	/*
	 * Constructor from a given details.
	 * <p>
	 * value = amount�10^exponent
	 *
	 * @param currency The currency. Must be the ISO code.
	 * @param amount   The amount
	 * @param exponent The exponent
	 */
	public MonetaryLimit(string currency, int amount, int exponent) {
		this.currency = new DerPrintableString(currency, true);
		this.amount = DerInteger.ValueOf(amount);
		this.exponent = DerInteger.ValueOf(exponent);
	}

	public virtual string Currency {
		get {
			return currency.GetString();
		}
	}

	public virtual BigInteger Amount {
		get {
			return amount.Value;
		}
	}

	public virtual BigInteger Exponent {
		get {
			return exponent.Value;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 * <p>
	 * Returns:
	 * <pre>
	 *    MonetaryLimitSyntax ::= SEQUENCE
	 *    {
	 *      currency PrintableString (SIZE(3)),
	 *      amount INTEGER,
	 *      exponent INTEGER
	 *    }
	 * </pre>
	 *
	 * @return a DERObject
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector seq = new Asn1EncodableVector(3);
		seq.Add(currency);
		seq.Add(amount);
		seq.Add(exponent);
		return new DerSequence(seq);
	}
}
