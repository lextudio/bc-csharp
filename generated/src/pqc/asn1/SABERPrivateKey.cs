namespace Org.BouncyCastle.Pqc.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// Expires 13 May 2022
///    SABERPrivateKey ::= SEQUENCE {
///        version     INTEGER  {v0(0)}    -- version (round 3)
///        z           OCTET STRING,       -- 32-byte random value z
///        s           OCTET STRING,       -- short integer polynomial s
///        PublicKey   [0] IMPLICIT SABERPublicKey OPTIONAL,
///                                        -- see next section
///        hpk         OCTET STRING        -- H(pk)
///    }
/// </summary>
public partial class SaberPrivateKey : Asn1Encodable {
	private int version;

	private byte[] z;

	private byte[] s;

	private byte[] hpk;

	private SaberPublicKey PublicKey;

	public SaberPrivateKey(int version, byte[] z, byte[] s, byte[] hpk) {
		this.version = version;
		if (version != 0) {
			throw new System.ArgumentException("unrecognized version");
		}
		this.z = z;
		this.s = s;
		this.hpk = hpk;
	}

	public SaberPrivateKey(int version, byte[] z, byte[] s, byte[] hpk, SaberPublicKey publicKey) {
		this.version = version;
		if (version != 0) {
			throw new System.ArgumentException("unrecognized version");
		}
		this.z = z;
		this.s = s;
		this.hpk = hpk;
		PublicKey = publicKey;
	}

	private SaberPrivateKey(Asn1Sequence seq) {
		version = DerInteger.GetInstance(seq.GetObjectAt(0)).IntValueExact;
		if (version != 0) {
			throw new System.ArgumentException("unrecognized version");
		}
		z = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(1)).Octets);
		s = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(2)).Octets);
		PublicKey = SaberPublicKey.GetInstance(seq.GetObjectAt(3));
		hpk = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(4)).Octets);
	}

	public virtual int Version {
		get {
			return version;
		}
	}

	public virtual byte[] Z {
		get {
			return z;
		}
	}

	public virtual byte[] S {
		get {
			return s;
		}
	}

	public virtual byte[] Hpk {
		get {
			return hpk;
		}
	}

	public virtual SaberPublicKey GetPublicKey() {
		return PublicKey;
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		v.Add(DerInteger.ValueOf(version));
		v.Add(new DerOctetString(z));
		v.Add(new DerOctetString(s));
		//todo optinal pubkey
		//v.add(new SABERPublicKey(PublicKey.getT()));
		v.Add(new DerOctetString(hpk));
		return new DerSequence(v);
	}

	public static SaberPrivateKey GetInstance(object o) {
		if (o is SaberPrivateKey) {
			return (SaberPrivateKey)o;
		}
		else if (o != null) {
			return new SaberPrivateKey(Asn1Sequence.GetInstance(o));
		}
		return null;
	}
}
