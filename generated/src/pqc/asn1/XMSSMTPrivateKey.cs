namespace Org.BouncyCastle.Pqc.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/// <summary>XMMSMTPrivateKey</summary>
/// <remarks>
/// <code>
///     XMMSMTPrivateKey ::= SEQUENCE {
///         version INTEGER -- 0, or 1 if maxIndex is present
///         keyData SEQUENCE {
///            index         INTEGER
///            secretKeySeed OCTET STRING
///            secretKeyPRF  OCTET STRING
///            publicSeed    OCTET STRING
///            root          OCTET STRING
///            maxIndex      [0] INTEGER OPTIONAL
///         }
///         bdsState CHOICE {
///             legacyBdsState [0] OCTET STRING,
///             binaryBdsState [1] OCTET STRING
///         } OPTIONAL
///             -- opaque, implementation-specific traversal state. [0] carries the
///             -- legacy Java serialization, [1] the versioned binary BDS state map.
///    }
/// </code>
/// </remarks>
public partial class XmssmtPrivateKey : Asn1Encodable {
	internal const int LEGACY_BDS_STATE = 0;

	internal const int BINARY_BDS_STATE = 1;

	private readonly int version;

	private readonly long index;

	private readonly long maxIndex;

	private readonly byte[] secretKeySeed;

	private readonly byte[] secretKeyPRF;

	private readonly byte[] publicSeed;

	private readonly byte[] root;

	private readonly byte[] bdsState;

	private readonly int bdsStateTag;

	/// <summary>
	/// Base constructor. bdsState is written in the binary [1] alternative; the legacy Java
	/// serialization is accepted on parsing but is no longer generated.
	/// </summary>
	public XmssmtPrivateKey(long index, byte[] secretKeySeed, byte[] secretKeyPRF, byte[] publicSeed, byte[] root, byte[] bdsState) {
		this.version = 0;
		this.bdsStateTag = BINARY_BDS_STATE;
		this.index = index;
		this.secretKeySeed = Arrays.Clone(secretKeySeed);
		this.secretKeyPRF = Arrays.Clone(secretKeyPRF);
		this.publicSeed = Arrays.Clone(publicSeed);
		this.root = Arrays.Clone(root);
		this.bdsState = Arrays.Clone(bdsState);
		this.maxIndex = -1;
	}

	/// <summary>
	/// Base constructor for a key carrying maxIndex. bdsState is written in the binary [1]
	/// alternative; the legacy Java serialization is accepted on parsing but is no longer generated.
	/// </summary>
	public XmssmtPrivateKey(long index, byte[] secretKeySeed, byte[] secretKeyPRF, byte[] publicSeed, byte[] root, byte[] bdsState, long maxIndex) {
		this.version = 1;
		this.bdsStateTag = BINARY_BDS_STATE;
		this.index = index;
		this.secretKeySeed = Arrays.Clone(secretKeySeed);
		this.secretKeyPRF = Arrays.Clone(secretKeyPRF);
		this.publicSeed = Arrays.Clone(publicSeed);
		this.root = Arrays.Clone(root);
		this.bdsState = Arrays.Clone(bdsState);
		this.maxIndex = maxIndex;
	}

	private XmssmtPrivateKey(Asn1Sequence seq) {
		DerInteger v = DerInteger.GetInstance(seq.GetObjectAt(0));
		if (!(v.HasValue(0) || v.HasValue(1))) {
			throw new System.ArgumentException("unknown version of sequence");
		}
		this.version = v.IntValueExact;
		if (seq.Count != 2 && seq.Count != 3) {
			throw new System.ArgumentException("key sequence wrong size");
		}
		Asn1Sequence keySeq = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
		this.index = DerInteger.GetInstance(keySeq.GetObjectAt(0)).LongValueExact;
		this.secretKeySeed = Arrays.Clone(Asn1OctetString.GetInstance(keySeq.GetObjectAt(1)).Octets);
		this.secretKeyPRF = Arrays.Clone(Asn1OctetString.GetInstance(keySeq.GetObjectAt(2)).Octets);
		this.publicSeed = Arrays.Clone(Asn1OctetString.GetInstance(keySeq.GetObjectAt(3)).Octets);
		this.root = Arrays.Clone(Asn1OctetString.GetInstance(keySeq.GetObjectAt(4)).Octets);
		if (keySeq.Count == 6) {
			Asn1TaggedObject tagged = Asn1TaggedObject.GetInstance(keySeq.GetObjectAt(5));
			if (tagged.TagNo != 0) {
				throw new System.ArgumentException("unknown tag in XMSSPrivateKey");
			}
			this.maxIndex = DerInteger.GetInstance(tagged, false).LongValueExact;
		}
		else if (keySeq.Count == 5) {
			this.maxIndex = -1;
		}
		else {
			throw new System.ArgumentException("keySeq should be 5 or 6 in length");
		}
		if (seq.Count == 3) {
			Asn1TaggedObject state = Asn1TaggedObject.GetInstance(seq.GetObjectAt(2));
			if (state.TagNo != LEGACY_BDS_STATE && state.TagNo != BINARY_BDS_STATE) {
				throw new System.ArgumentException("unknown bdsState choice in XMSSMTPrivateKey");
			}
			this.bdsStateTag = state.TagNo;
			this.bdsState = Arrays.Clone(Asn1OctetString.GetInstance(state, true).Octets);
		}
		else {
			this.bdsStateTag = LEGACY_BDS_STATE;
			this.bdsState = null;
		}
	}

	public static XmssmtPrivateKey GetInstance(object o) {
		if (o is XmssmtPrivateKey) {
			return (XmssmtPrivateKey)o;
		}
		else if (o != null) {
			return new XmssmtPrivateKey(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual int Version {
		get {
			return version;
		}
	}

	public virtual long Index {
		get {
			return index;
		}
	}

	public virtual long MaxIndex {
		get {
			return maxIndex;
		}
	}

	public virtual byte[] SecretKeySeed {
		get {
			return Arrays.Clone(secretKeySeed);
		}
	}

	public virtual byte[] SecretKeyPRF {
		get {
			return Arrays.Clone(secretKeyPRF);
		}
	}

	public virtual byte[] PublicSeed {
		get {
			return Arrays.Clone(publicSeed);
		}
	}

	public virtual byte[] Root {
		get {
			return Arrays.Clone(root);
		}
	}

	public virtual byte[] BdsState {
		get {
			return Arrays.Clone(bdsState);
		}
	}

	/// <summary>
	/// Return true if bdsState was carried in the versioned binary BDS state alternative ([1]),
	/// false if it was carried in the legacy Java serialization alternative ([0]).
	/// </summary>
	public virtual bool HasBinaryBdsState() {
		return bdsStateTag == BINARY_BDS_STATE;
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		if (maxIndex >= 0) {
			v.Add(DerInteger.One);
			// version 1
		}
		else {
			v.Add(DerInteger.Zero);
			// version 0
		}
		Asn1EncodableVector vK = new Asn1EncodableVector();
		vK.Add(DerInteger.ValueOf(index));
		vK.Add(new DerOctetString(secretKeySeed));
		vK.Add(new DerOctetString(secretKeyPRF));
		vK.Add(new DerOctetString(publicSeed));
		vK.Add(new DerOctetString(root));
		if (maxIndex >= 0) {
			vK.Add(new DerTaggedObject(false, 0, DerInteger.ValueOf(maxIndex)));
		}
		v.Add(new DerSequence(vK));
		if (bdsState != null) {
			v.Add(new DerTaggedObject(true, bdsStateTag, new DerOctetString(bdsState)));
		}
		return new DerSequence(v);
	}
}
