namespace Org.BouncyCastle.Asn1.X509.Qualified;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>The MonetaryValue object.</summary>
/// <remarks>
/// <code>
/// MonetaryValue  ::=  SEQUENCE {
///       currency              Iso4217CurrencyCode,
///       amount               INTEGER,
///       exponent             INTEGER }
/// -- value = amount * 10^exponent
/// </code>
/// </remarks>
public partial class MonetaryValue : Asn1Encodable {
	private Iso4217CurrencyCode currency;

	private DerInteger amount;

	private DerInteger exponent;

	public static MonetaryValue GetInstance(object obj) {
		if (obj is MonetaryValue) {
			return (MonetaryValue)obj;
		}
		if (obj != null) {
			return new MonetaryValue(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private MonetaryValue(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.Objects;
		// currency
		currency = Iso4217CurrencyCode.GetInstance(e.NextElement());
		// hashAlgorithm
		amount = DerInteger.GetInstance(e.NextElement());
		// exponent
		exponent = DerInteger.GetInstance(e.NextElement());
	}

	public MonetaryValue(Iso4217CurrencyCode currency, int amount, int exponent) {
		this.currency = currency;
		this.amount = DerInteger.ValueOf(amount);
		this.exponent = DerInteger.ValueOf(exponent);
	}

	public virtual Iso4217CurrencyCode Currency {
		get {
			return currency;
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

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector seq = new Asn1EncodableVector(3);
		seq.Add(currency);
		seq.Add(amount);
		seq.Add(exponent);
		return new DerSequence(seq);
	}
}
