namespace Org.BouncyCastle.Asn1.CryptoPro;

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

public partial class Gost2814789KeyWrapParameters : Asn1Encodable {
	private readonly DerObjectIdentifier encryptionParamSet;

	private readonly byte[] ukm;

	private Gost2814789KeyWrapParameters(Asn1Sequence seq) {
		if (seq.Count == 2) {
			this.encryptionParamSet = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
			this.ukm = Asn1OctetString.GetInstance(seq.GetObjectAt(1)).GetOctets();
		}
		else if (seq.Count == 1) {
			this.encryptionParamSet = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
			this.ukm = null;
		}
		else {
			throw new System.ArgumentException("unknown sequence length: " + seq.Count);
		}
	}

	public Gost2814789KeyWrapParameters(DerObjectIdentifier encryptionParamSet) : this(encryptionParamSet, null) {
	}

	public Gost2814789KeyWrapParameters(DerObjectIdentifier encryptionParamSet, byte[] ukm) {
		this.encryptionParamSet = encryptionParamSet;
		this.ukm = Arrays.Clone(ukm);
	}

	public static Gost2814789KeyWrapParameters GetInstance(object obj) {
		if (obj is Gost2814789KeyWrapParameters) {
			return (Gost2814789KeyWrapParameters)obj;
		}
		if (obj != null) {
			return new Gost2814789KeyWrapParameters(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerObjectIdentifier EncryptionParamSet {
		get {
			return encryptionParamSet;
		}
	}

	public virtual byte[] Ukm {
		get {
			return Arrays.Clone(ukm);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(encryptionParamSet);
		if (ukm != null) {
			v.Add(new DerOctetString(ukm));
		}
		return new DerSequence(v);
	}
}
