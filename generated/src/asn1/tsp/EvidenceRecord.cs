namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc4998">RFC 4998</see>:
/// Evidence Record Syntax (ERS)
/// </summary>
/// <remarks>
/// <code>
/// EvidenceRecord ::= SEQUENCE {
///   version                   INTEGER { v1(1) } ,
///   digestAlgorithms          SEQUENCE OF AlgorithmIdentifier,
///   cryptoInfos               [0] CryptoInfos OPTIONAL,
///   encryptionInfo            [1] EncryptionInfo OPTIONAL,
///   archiveTimeStampSequence  ArchiveTimeStampSequence
/// }
///
/// CryptoInfos ::= SEQUENCE SIZE (1..MAX) OF Attribute
/// </code>
/// </remarks>
public partial class EvidenceRecord : Asn1Encodable {
	/// <summary>
	/// ERS {iso(1) identified-organization(3) dod(6) internet(1) security(5) mechanisms(5) ltans(11)
	/// id-mod(0) id-mod-ers88(2) id-mod-ers88-v1(1) }
	/// </summary>
	private static readonly DerObjectIdentifier OID = new DerObjectIdentifier("1.3.6.1.5.5.11.0.2.1");

	private DerInteger version = DerInteger.One;

	private Asn1Sequence digestAlgorithms;

	private CryptoInfos cryptoInfos;

	private EncryptionInfo encryptionInfo;

	private global::Org.BouncyCastle.Asn1.Tsp.ArchiveTimeStampSequence archiveTimeStampSequence;

	/// <summary>Return an EvidenceRecord from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <returns>an EvidenceRecord instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static EvidenceRecord GetInstance(object obj) {
		if (obj is EvidenceRecord) {
			return (EvidenceRecord)obj;
		}
		else if (obj != null) {
			return new EvidenceRecord(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static EvidenceRecord GetInstance(Asn1TaggedObject tagged, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(tagged, @explicit));
	}

	private EvidenceRecord(EvidenceRecord evidenceRecord, global::Org.BouncyCastle.Asn1.Tsp.ArchiveTimeStampSequence replacementSequence, ArchiveTimeStamp newChainTimeStamp) {
		this.version = evidenceRecord.version;
		// check the list of digest algorithms is correct.
		if (newChainTimeStamp != null) {
			AlgorithmIdentifier algId = newChainTimeStamp.DigestAlgorithmIdentifier;
			Asn1EncodableVector vector = new Asn1EncodableVector();
			Enumeration<object> enumeration = evidenceRecord.digestAlgorithms.Objects;
			bool found = false;
			while (enumeration.HasMoreElements()) {
				AlgorithmIdentifier algorithmIdentifier = AlgorithmIdentifier.GetInstance(enumeration.NextElement());
				vector.Add(algorithmIdentifier);
				if (algorithmIdentifier.Equals(algId)) {
					found = true;
					break;
				}
			}
			if (!found) {
				vector.Add(algId);
				this.digestAlgorithms = new DerSequence(vector);
			}
			else {
				this.digestAlgorithms = evidenceRecord.digestAlgorithms;
			}
		}
		else {
			this.digestAlgorithms = evidenceRecord.digestAlgorithms;
		}
		this.cryptoInfos = evidenceRecord.cryptoInfos;
		this.encryptionInfo = evidenceRecord.encryptionInfo;
		this.archiveTimeStampSequence = replacementSequence;
	}

	/// <summary>
	/// Build a basic evidence record from an initial
	/// ArchiveTimeStamp.
	/// </summary>
	public EvidenceRecord(CryptoInfos cryptoInfos, EncryptionInfo encryptionInfo, ArchiveTimeStamp archiveTimeStamp) {
		this.digestAlgorithms = new DerSequence(archiveTimeStamp.DigestAlgorithmIdentifier);
		this.cryptoInfos = cryptoInfos;
		this.encryptionInfo = encryptionInfo;
		this.archiveTimeStampSequence = new global::Org.BouncyCastle.Asn1.Tsp.ArchiveTimeStampSequence(new ArchiveTimeStampChain(archiveTimeStamp));
	}

	public EvidenceRecord(AlgorithmIdentifier[] digestAlgorithms, CryptoInfos cryptoInfos, EncryptionInfo encryptionInfo, global::Org.BouncyCastle.Asn1.Tsp.ArchiveTimeStampSequence archiveTimeStampSequence) {
		this.digestAlgorithms = new DerSequence(digestAlgorithms);
		this.cryptoInfos = cryptoInfos;
		this.encryptionInfo = encryptionInfo;
		this.archiveTimeStampSequence = archiveTimeStampSequence;
	}

	private EvidenceRecord(Asn1Sequence sequence) {
		// RFC 4998 sec. 4: version, digestAlgorithms and archiveTimeStampSequence are mandatory,
		// cryptoInfos [0] and encryptionInfo [1] optional - so 3 to 5 elements inclusive.
		if (sequence.Count < 3 || sequence.Count > 5) {
			throw new System.ArgumentException("wrong sequence size in constructor: " + sequence.Count);
		}
		DerInteger versionNumber = DerInteger.GetInstance(sequence.GetObjectAt(0));
		if (!versionNumber.HasValue(1)) {
			throw new System.ArgumentException("incompatible version");
		}
		this.version = versionNumber;
		this.digestAlgorithms = Asn1Sequence.GetInstance(sequence.GetObjectAt(1));
		int lastTagNo = -1;
		for (int i = 2; i != sequence.Count - 1; i++) {
			Asn1Encodable @object = sequence.GetObjectAt(i);
			if (@object is Asn1TaggedObject) {
				Asn1TaggedObject asn1TaggedObject = Asn1TaggedObject.GetInstance(@object, IBerTags.ContextSpecific);
				if (asn1TaggedObject.TagNo <= lastTagNo) {
					throw new System.ArgumentException("tag [" + asn1TaggedObject.TagNo + "] repeated or out of order");
				}
				lastTagNo = asn1TaggedObject.TagNo;
				switch (asn1TaggedObject.TagNo) {
				case 0:
					cryptoInfos = CryptoInfos.GetInstance(asn1TaggedObject, false);
					break;
				case 1:
					encryptionInfo = EncryptionInfo.GetInstance(asn1TaggedObject, false);
					break;
				default:
					throw new System.ArgumentException("unknown tag in getInstance: " + asn1TaggedObject.TagNo);
				}
			}
			else {
				throw new System.ArgumentException("unknown object in getInstance: " + @object.GetType().GetName());
			}
		}
		archiveTimeStampSequence = global::Org.BouncyCastle.Asn1.Tsp.ArchiveTimeStampSequence.GetInstance(sequence.GetObjectAt(sequence.Count - 1));
	}

	public virtual AlgorithmIdentifier[] DigestAlgorithms {
		get {
			AlgorithmIdentifier[] rv = new AlgorithmIdentifier[digestAlgorithms.Count];
			for (int i = 0; i != rv.Length; i++) {
				rv[i] = AlgorithmIdentifier.GetInstance(digestAlgorithms.GetObjectAt(i));
			}
			return rv;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Tsp.ArchiveTimeStampSequence ArchiveTimeStampSequence {
		get {
			return archiveTimeStampSequence;
		}
	}

	/// <summary>Return a new EvidenceRecord with an added ArchiveTimeStamp</summary>
	/// <param name="ats">the archive timestamp to add</param>
	/// <param name="newChain">
	/// states whether this new archive timestamp must be added as part of a
	///                    new sequence (i.e. in the case of hashtree renewal) or not (i.e. in the case of timestamp
	///                    renewal)
	/// </param>
	/// <returns>the new EvidenceRecord</returns>
	public virtual EvidenceRecord AddArchiveTimeStamp(ArchiveTimeStamp ats, bool newChain) {
		if (newChain) {
			ArchiveTimeStampChain chain = new ArchiveTimeStampChain(ats);
			return new EvidenceRecord(this, archiveTimeStampSequence.Append(chain), ats);
		}
		else {
			ArchiveTimeStampChain[] chains = archiveTimeStampSequence.ArchiveTimeStampChains;
			AlgorithmIdentifier digAlg = chains[chains.Length - 1].ArchiveTimestamps[0].DigestAlgorithmIdentifier;
			if (!digAlg.Equals(ats.DigestAlgorithmIdentifier)) {
				throw new System.ArgumentException("mismatch of digest algorithm in addArchiveTimeStamp");
			}
			chains[chains.Length - 1] = chains[chains.Length - 1].Append(ats);
			return new EvidenceRecord(this, new global::Org.BouncyCastle.Asn1.Tsp.ArchiveTimeStampSequence(chains), null);
		}
	}

	public override string ToString() {
		return ("EvidenceRecord: Oid(" + OID + ")");
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector vector = new Asn1EncodableVector(5);
		vector.Add(version);
		vector.Add(digestAlgorithms);
		if (null != cryptoInfos) {
			vector.Add(new DerTaggedObject(false, 0, cryptoInfos));
		}
		if (null != encryptionInfo) {
			vector.Add(new DerTaggedObject(false, 1, encryptionInfo));
		}
		vector.Add(archiveTimeStampSequence);
		return new DerSequence(vector);
	}
}
