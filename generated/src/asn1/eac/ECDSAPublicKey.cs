namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>an Iso7816ECDSAPublicKeyStructure structure.</summary>
/// <remarks>
/// <code>
///  Certificate Holder Authorization ::= SEQUENCE {
///      ASN1TaggedObject primeModulusP;        // OPTIONAL
///      ASN1TaggedObject firstCoefA;            // OPTIONAL
///      ASN1TaggedObject secondCoefB;        // OPTIONAL
///      ASN1TaggedObject basePointG;            // OPTIONAL
///      ASN1TaggedObject orderOfBasePointR;    // OPTIONAL
///      ASN1TaggedObject publicPointY;        //REQUIRED
///      ASN1TaggedObject    cofactorF;            // OPTIONAL
///  }
/// </code>
/// </remarks>
public partial class ECDsaPublicKey : PublicKeyDataObject {
	private DerObjectIdentifier usage;

	private BigInteger primeModulusP;

	// OPTIONAL
	private BigInteger firstCoefA;

	// OPTIONAL
	private BigInteger secondCoefB;

	// OPTIONAL
	private byte[] basePointG;

	// OPTIONAL
	private BigInteger orderOfBasePointR;

	// OPTIONAL
	private byte[] publicPointY;

	//REQUIRED
	private BigInteger cofactorF;

	// OPTIONAL
	private int options;

	private const int P = 0x01;

	private const int A = 0x02;

	private const int B = 0x04;

	private const int G = 0x08;

	private const int R = 0x10;

	private const int Y = 0x20;

	private const int F = 0x40;

	internal ECDsaPublicKey(Asn1Sequence seq) {
		Enumeration<object> en = seq.Objects;
		this.usage = DerObjectIdentifier.GetInstance(en.NextElement());
		options = 0;
		int lastTagNo = 0;
		while (en.HasMoreElements()) {
			object obj = en.NextElement();
			if (obj is Asn1TaggedObject) {
				Asn1TaggedObject to = Asn1TaggedObject.GetInstance(obj, IBerTags.ContextSpecific);
				if (to.TagNo <= lastTagNo) {
					throw new System.ArgumentException("tag [" + to.TagNo + "] repeated or out of order");
				}
				lastTagNo = to.TagNo;
				switch (to.TagNo) {
				case 0x1:
					SetPrimeModulusP(UnsignedInteger.GetInstance(to).GetValue());
					break;
				case 0x2:
					SetFirstCoefA(UnsignedInteger.GetInstance(to).GetValue());
					break;
				case 0x3:
					SetSecondCoefB(UnsignedInteger.GetInstance(to).GetValue());
					break;
				case 0x4:
					SetBasePointG(Asn1OctetString.GetInstance(to, false));
					break;
				case 0x5:
					SetOrderOfBasePointR(UnsignedInteger.GetInstance(to).GetValue());
					break;
				case 0x6:
					SetPublicPointY(Asn1OctetString.GetInstance(to, false));
					break;
				case 0x7:
					SetCofactorF(UnsignedInteger.GetInstance(to).GetValue());
					break;
				default:
					options = 0;
					throw new System.ArgumentException("Unknown Object Identifier!");
				}
			}
			else {
				throw new System.ArgumentException("Unknown Object Identifier!");
			}
		}
		if (options != 0x20 && options != 0x7F) {
			throw new System.ArgumentException("All options must be either present or absent!");
		}
	}

	public ECDsaPublicKey(DerObjectIdentifier usage, byte[] ppY) {
		this.usage = usage;
		SetPublicPointY(new DerOctetString(ppY));
	}

	public ECDsaPublicKey(DerObjectIdentifier usage, BigInteger p, BigInteger a, BigInteger b, byte[] basePoint, BigInteger order, byte[] publicPoint, int cofactor) {
		this.usage = usage;
		SetPrimeModulusP(p);
		SetFirstCoefA(a);
		SetSecondCoefB(b);
		SetBasePointG(new DerOctetString(basePoint));
		SetOrderOfBasePointR(order);
		SetPublicPointY(new DerOctetString(publicPoint));
		SetCofactorF(BigInteger.ValueOf(cofactor));
	}

	public override DerObjectIdentifier Usage {
		get {
			return usage;
		}
	}

	public virtual byte[] BasePointG {
		get {
			if ((options & G) != 0) {
				return Arrays.Clone(basePointG);
			}
			else {
				return null;
			}
		}
	}

	private void SetBasePointG(Asn1OctetString basePointG) {
		if ((options & G) == 0) {
			options |= G;
			this.basePointG = basePointG.GetOctets();
		}
		else {
			throw new System.ArgumentException("Base Point G already set");
		}
	}

	public virtual BigInteger CofactorF {
		get {
			if ((options & F) != 0) {
				return cofactorF;
			}
			else {
				return null;
			}
		}
	}

	private void SetCofactorF(BigInteger cofactorF) {
		if ((options & F) == 0) {
			options |= F;
			this.cofactorF = cofactorF;
		}
		else {
			throw new System.ArgumentException("Cofactor F already set");
		}
	}

	public virtual BigInteger FirstCoefA {
		get {
			if ((options & A) != 0) {
				return firstCoefA;
			}
			else {
				return null;
			}
		}
	}

	private void SetFirstCoefA(BigInteger firstCoefA) {
		if ((options & A) == 0) {
			options |= A;
			this.firstCoefA = firstCoefA;
		}
		else {
			throw new System.ArgumentException("First Coef A already set");
		}
	}

	public virtual BigInteger OrderOfBasePointR {
		get {
			if ((options & R) != 0) {
				return orderOfBasePointR;
			}
			else {
				return null;
			}
		}
	}

	private void SetOrderOfBasePointR(BigInteger orderOfBasePointR) {
		if ((options & R) == 0) {
			options |= R;
			this.orderOfBasePointR = orderOfBasePointR;
		}
		else {
			throw new System.ArgumentException("Order of base point R already set");
		}
	}

	public virtual BigInteger PrimeModulusP {
		get {
			if ((options & P) != 0) {
				return primeModulusP;
			}
			else {
				return null;
			}
		}
	}

	private void SetPrimeModulusP(BigInteger primeModulusP) {
		if ((options & P) == 0) {
			options |= P;
			this.primeModulusP = primeModulusP;
		}
		else {
			throw new System.ArgumentException("Prime Modulus P already set");
		}
	}

	public virtual byte[] PublicPointY {
		get {
			if ((options & Y) != 0) {
				return Arrays.Clone(publicPointY);
			}
			else {
				return null;
			}
		}
	}

	private void SetPublicPointY(Asn1OctetString publicPointY) {
		if ((options & Y) == 0) {
			options |= Y;
			this.publicPointY = publicPointY.GetOctets();
		}
		else {
			throw new System.ArgumentException("Public Point Y already set");
		}
	}

	public virtual BigInteger SecondCoefB {
		get {
			if ((options & B) != 0) {
				return secondCoefB;
			}
			else {
				return null;
			}
		}
	}

	private void SetSecondCoefB(BigInteger secondCoefB) {
		if ((options & B) == 0) {
			options |= B;
			this.secondCoefB = secondCoefB;
		}
		else {
			throw new System.ArgumentException("Second Coef B already set");
		}
	}

	public virtual bool HasParameters() {
		return primeModulusP != null;
	}

	public virtual Asn1EncodableVector GetASN1EncodableVector(DerObjectIdentifier oid, bool publicPointOnly) {
		Asn1EncodableVector v = new Asn1EncodableVector(8);
		v.Add(oid);
		if (!publicPointOnly) {
			v.Add(new UnsignedInteger(0x01, PrimeModulusP));
			v.Add(new UnsignedInteger(0x02, FirstCoefA));
			v.Add(new UnsignedInteger(0x03, SecondCoefB));
			v.Add(new DerTaggedObject(false, 0x04, new DerOctetString(BasePointG)));
			v.Add(new UnsignedInteger(0x05, OrderOfBasePointR));
		}
		v.Add(new DerTaggedObject(false, 0x06, new DerOctetString(PublicPointY)));
		if (!publicPointOnly) {
			v.Add(new UnsignedInteger(0x07, CofactorF));
		}
		return v;
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(GetASN1EncodableVector(usage, !HasParameters()));
	}
}
