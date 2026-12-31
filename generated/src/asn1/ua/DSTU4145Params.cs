namespace Org.BouncyCastle.Asn1.UA;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class Dstu4145Params : Asn1Encodable {
	private static readonly byte[] DEFAULT_DKE = new byte[] { unchecked((byte)(0xa9)), unchecked((byte)(0xd6)), unchecked((byte)(0xeb)), 0x45, unchecked((byte)(0xf1)), 0x3c, 0x70, unchecked((byte)(0x82)), unchecked((byte)(0x80)), unchecked((byte)(0xc4)), unchecked((byte)(0x96)), 0x7b, 0x23, 0x1f, 0x5e, unchecked((byte)(0xad)), unchecked((byte)(0xf6)), 0x58, unchecked((byte)(0xeb)), unchecked((byte)(0xa4)), unchecked((byte)(0xc0)), 0x37, 0x29, 0x1d, 0x38, unchecked((byte)(0xd9)), 0x6b, unchecked((byte)(0xf0)), 0x25, unchecked((byte)(0xca)), 0x4e, 0x17, unchecked((byte)(0xf8)), unchecked((byte)(0xe9)), 0x72, 0x0d, unchecked((byte)(0xc6)), 0x15, unchecked((byte)(0xb4)), 0x3a, 0x28, unchecked((byte)(0x97)), 0x5f, 0x0b, unchecked((byte)(0xc1)), unchecked((byte)(0xde)), unchecked((byte)(0xa3)), 0x64, 0x38, unchecked((byte)(0xb5)), 0x64, unchecked((byte)(0xea)), 0x2c, 0x17, unchecked((byte)(0x9f)), unchecked((byte)(0xd0)), 0x12, 0x3e, 0x6d, unchecked((byte)(0xb8)), unchecked((byte)(0xfa)), unchecked((byte)(0xc5)), 0x79, 0x04 };

	private DerObjectIdentifier namedCurve;

	private Dstu4145ECBinary ecbinary;

	private byte[] dke = DEFAULT_DKE;

	public Dstu4145Params(DerObjectIdentifier namedCurve) {
		this.namedCurve = namedCurve;
	}

	public Dstu4145Params(DerObjectIdentifier namedCurve, global::Org.BouncyCastle.Asn1.Asn1OctetString dke) {
		byte[] dke_ = Org.BouncyCastle.Sharpen.NetTypes.ToBytes(dke);
		this.namedCurve = namedCurve;
		this.dke = Arrays.Clone(dke_);
	}

	public Dstu4145Params(Dstu4145ECBinary ecbinary) {
		this.ecbinary = ecbinary;
	}

	public virtual bool IsNamedCurve {
		get {
			return namedCurve != null;
		}
	}

	public virtual Dstu4145ECBinary ECBinary {
		get {
			return ecbinary;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString Dke {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(Arrays.Clone(dke));
		}
	}

	public static global::Org.BouncyCastle.Asn1.Asn1OctetString DefaultDke {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(Arrays.Clone(DEFAULT_DKE));
		}
	}

	public virtual DerObjectIdentifier NamedCurve {
		get {
			return namedCurve;
		}
	}

	public static Dstu4145Params GetInstance(object obj) {
		if (obj is Dstu4145Params) {
			return (Dstu4145Params)obj;
		}
		if (obj != null) {
			Asn1Sequence seq = Asn1Sequence.GetInstance(obj);
			if (seq.Count < 1 || seq.Count > 2) {
				throw new System.ArgumentException("Bad sequence size: " + seq.Count);
			}
			Dstu4145Params @params;
			if (seq.GetObjectAt(0) is DerObjectIdentifier) {
				@params = new Dstu4145Params(DerObjectIdentifier.GetInstance(seq.GetObjectAt(0)));
			}
			else {
				@params = new Dstu4145Params(Dstu4145ECBinary.GetInstance(seq.GetObjectAt(0)));
			}
			if (seq.Count == 2) {
				@params.dke = Asn1OctetString.GetInstance(seq.GetObjectAt(1)).GetOctets();
				if (@params.dke.Length != DEFAULT_DKE.Length) {
					throw new System.ArgumentException("object parse error");
				}
			}
			return @params;
		}
		throw new System.ArgumentException("object parse error");
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (namedCurve != null) {
			v.Add(namedCurve);
		}
		else {
			v.Add(ecbinary);
		}
		if (!Arrays.AreEqual(dke, DEFAULT_DKE)) {
			v.Add(new DerOctetString(dke));
		}
		return new DerSequence(v);
	}
}
