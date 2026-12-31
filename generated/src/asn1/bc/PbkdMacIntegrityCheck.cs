namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using KeyDerivationFunc = Org.BouncyCastle.Asn1.Pkcs.KeyDerivationFunc;

/// <summary>
/// <code>
/// PbkdMacIntegrityCheck ::= SEQUENCE {
///     macAlgorithm AlgorithmIdentifier,
///     pbkdAlgorithm KeyDerivationFunc,
///     mac OCTET STRING
/// }
/// </code>
/// </summary>
public partial class PbkdMacIntegrityCheck : Asn1Encodable {
	private readonly AlgorithmIdentifier macAlgorithm;

	private readonly KeyDerivationFunc pbkdAlgorithm;

	private readonly Asn1OctetString mac;

	public PbkdMacIntegrityCheck(AlgorithmIdentifier macAlgorithm, KeyDerivationFunc pbkdAlgorithm, byte[] mac) {
		this.macAlgorithm = macAlgorithm;
		this.pbkdAlgorithm = pbkdAlgorithm;
		this.mac = new DerOctetString(Arrays.Clone(mac));
	}

	private PbkdMacIntegrityCheck(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.macAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		this.pbkdAlgorithm = KeyDerivationFunc.GetInstance(seq.GetObjectAt(1));
		this.mac = Asn1OctetString.GetInstance(seq.GetObjectAt(2));
	}

	public static PbkdMacIntegrityCheck GetInstance(object o) {
		if (o is PbkdMacIntegrityCheck) {
			return (PbkdMacIntegrityCheck)o;
		}
		else if (o != null) {
			return new PbkdMacIntegrityCheck(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier MacAlgorithm {
		get {
			return macAlgorithm;
		}
	}

	public virtual KeyDerivationFunc PbkdAlgorithm {
		get {
			return pbkdAlgorithm;
		}
	}

	public virtual byte[] Mac {
		get {
			return Arrays.Clone(mac.GetOctets());
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(macAlgorithm);
		v.Add(pbkdAlgorithm);
		v.Add(mac);
		return new DerSequence(v);
	}
}
