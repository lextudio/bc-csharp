namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>an Iso7816RSAPublicKeyStructure structure.</summary>
/// <remarks>
/// <code>
///  Certificate Holder Authorization ::= SEQUENCE {
///      // modulus should be at least 1024bit and a multiple of 512.
///      DERTaggedObject        modulus,
///      // access rights    exponent
///      DERTaggedObject    accessRights,
///  }
/// </code>
/// </remarks>
public partial class RsaPublicKey : PublicKeyDataObject {
	private DerObjectIdentifier usage;

	private BigInteger modulus;

	private BigInteger exponent;

	private int valid = 0;

	private static int modulusValid = 0x01;

	private static int exponentValid = 0x02;

	internal RsaPublicKey(Asn1Sequence seq) {
		Enumeration<object> en = seq.Objects;
		this.usage = DerObjectIdentifier.GetInstance(en.NextElement());
		int lastTagNo = 0;
		while (en.HasMoreElements()) {
			UnsignedInteger val = UnsignedInteger.GetInstance(en.NextElement());
			if (val.GetTagNo() <= lastTagNo) {
				throw new System.ArgumentException("tag [" + val.GetTagNo() + "] repeated or out of order");
			}
			lastTagNo = val.GetTagNo();
			switch (val.GetTagNo()) {
			case 0x1:
				SetModulus(val);
				break;
			case 0x2:
				SetExponent(val);
				break;
			default:
				throw new System.ArgumentException("Unknown DERTaggedObject :" + val.GetTagNo() + "-> not an Iso7816RSAPublicKeyStructure");
			}
		}
		if (valid != 0x3) {
			throw new System.ArgumentException("missing argument -> not an Iso7816RSAPublicKeyStructure");
		}
	}

	public RsaPublicKey(DerObjectIdentifier usage, BigInteger modulus, BigInteger exponent) {
		this.usage = usage;
		this.modulus = modulus;
		this.exponent = exponent;
	}

	public override DerObjectIdentifier Usage {
		get {
			return usage;
		}
	}

	public virtual BigInteger Modulus {
		get {
			return modulus;
		}
	}

	public virtual BigInteger PublicExponent {
		get {
			return exponent;
		}
	}

	private void SetModulus(UnsignedInteger modulus) {
		if ((valid & modulusValid) == 0) {
			valid |= modulusValid;
			this.modulus = modulus.GetValue();
		}
		else {
			throw new System.ArgumentException("Modulus already set");
		}
	}

	private void SetExponent(UnsignedInteger exponent) {
		if ((valid & exponentValid) == 0) {
			valid |= exponentValid;
			this.exponent = exponent.GetValue();
		}
		else {
			throw new System.ArgumentException("Exponent already set");
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(usage);
		v.Add(new UnsignedInteger(0x01, Modulus));
		v.Add(new UnsignedInteger(0x02, PublicExponent));
		return new DerSequence(v);
	}
}
