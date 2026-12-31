namespace Org.BouncyCastle.Asn1.Icao;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>The LDSSecurityObject object (V1.8).</summary>
/// <remarks>
/// <code>
/// LDSSecurityObject ::= SEQUENCE {
///   version                LDSSecurityObjectVersion,
///   hashAlgorithm          DigestAlgorithmIdentifier,
///   dataGroupHashValues    SEQUENCE SIZE (2..ub-DataGroups) OF DataHashGroup,
///   ldsVersionInfo         LDSVersionInfo OPTIONAL
///   -- if present, version MUST be v1 }
///
/// DigestAlgorithmIdentifier ::= AlgorithmIdentifier,
///
/// LDSSecurityObjectVersion :: INTEGER {V0(0)}
/// </code>
/// </remarks>
public partial class LdsSecurityObject : Asn1Encodable, IIcaoObjectIdentifiers {
	public const int UBDataGroups = 16;

	private DerInteger version = DerInteger.Zero;

	private AlgorithmIdentifier digestAlgorithmIdentifier;

	private DataGroupHash[] datagroupHash;

	private LdsVersionInfo versionInfo;

	public static LdsSecurityObject GetInstance(object obj) {
		if (obj is LdsSecurityObject) {
			return (LdsSecurityObject)obj;
		}
		else if (obj != null) {
			return new LdsSecurityObject(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private LdsSecurityObject(Asn1Sequence seq) {
		if (seq == null || seq.Count == 0) {
			throw new System.ArgumentException("null or empty sequence passed.");
		}
		Enumeration<object> e = seq.Objects;
		// version
		version = DerInteger.GetInstance(e.NextElement());
		// digestAlgorithmIdentifier
		digestAlgorithmIdentifier = AlgorithmIdentifier.GetInstance(e.NextElement());
		Asn1Sequence datagroupHashSeq = Asn1Sequence.GetInstance(e.NextElement());
		if (version.HasValue(1)) {
			versionInfo = LdsVersionInfo.GetInstance(e.NextElement());
		}
		CheckDatagroupHashSeqSize(datagroupHashSeq.Count);
		datagroupHash = new DataGroupHash[datagroupHashSeq.Count];
		for (int i = 0; i < datagroupHashSeq.Count; i++) {
			datagroupHash[i] = DataGroupHash.GetInstance(datagroupHashSeq.GetObjectAt(i));
		}
	}

	public LdsSecurityObject(AlgorithmIdentifier digestAlgorithmIdentifier, DataGroupHash[] datagroupHash) {
		this.version = DerInteger.Zero;
		this.digestAlgorithmIdentifier = digestAlgorithmIdentifier;
		this.datagroupHash = Copy(datagroupHash);
		CheckDatagroupHashSeqSize(datagroupHash.Length);
	}

	public LdsSecurityObject(AlgorithmIdentifier digestAlgorithmIdentifier, DataGroupHash[] datagroupHash, LdsVersionInfo versionInfo) {
		this.version = DerInteger.One;
		this.digestAlgorithmIdentifier = digestAlgorithmIdentifier;
		this.datagroupHash = Copy(datagroupHash);
		this.versionInfo = versionInfo;
		CheckDatagroupHashSeqSize(datagroupHash.Length);
	}

	private void CheckDatagroupHashSeqSize(int size) {
		if ((size < 2) || (size > UBDataGroups)) {
			throw new System.ArgumentException("wrong size in DataGroupHashValues : not in (2.." + UBDataGroups + ")");
		}
	}

	public virtual global::Org.BouncyCastle.Math.BigInteger Version {
		get {
			return version.Value;
		}
	}

	public virtual AlgorithmIdentifier DigestAlgorithmIdentifier {
		get {
			return digestAlgorithmIdentifier;
		}
	}

	public virtual DataGroupHash[] DatagroupHash {
		get {
			return Copy(datagroupHash);
		}
	}

	public virtual LdsVersionInfo VersionInfo {
		get {
			return versionInfo;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector seq = new Asn1EncodableVector(4);
		seq.Add(version);
		seq.Add(digestAlgorithmIdentifier);
		seq.Add(new DerSequence(datagroupHash));
		if (versionInfo != null) {
			seq.Add(versionInfo);
		}
		return new DerSequence(seq);
	}

	private DataGroupHash[] Copy(DataGroupHash[] dgHash) {
		DataGroupHash[] rv = new DataGroupHash[dgHash.Length];
		JavaSystem.Arraycopy(dgHash, 0, rv, 0, rv.Length);
		return rv;
	}
}
