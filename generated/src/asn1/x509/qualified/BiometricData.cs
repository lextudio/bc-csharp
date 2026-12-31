namespace Org.BouncyCastle.Asn1.X509.Qualified;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>The BiometricData object.</summary>
/// <remarks>
/// <code>
/// BiometricData  ::=  SEQUENCE {
///       typeOfBiometricData  TypeOfBiometricData,
///       hashAlgorithm        AlgorithmIdentifier,
///       biometricDataHash    OCTET STRING,
///       sourceDataUri        IA5String OPTIONAL  }
/// </code>
/// </remarks>
public partial class BiometricData : Asn1Encodable {
	private global::Org.BouncyCastle.Asn1.X509.Qualified.TypeOfBiometricData typeOfBiometricData;

	private AlgorithmIdentifier hashAlgorithm;

	private Asn1OctetString biometricDataHash;

	private Asn1ia5String sourceDataUri;

	public static BiometricData GetInstance(object obj) {
		if (obj is BiometricData) {
			return (BiometricData)obj;
		}
		if (obj != null) {
			return new BiometricData(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private BiometricData(Asn1Sequence seq) {
		if (seq.Count < 3 || seq.Count > 4) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.Objects;
		// typeOfBiometricData
		typeOfBiometricData = global::Org.BouncyCastle.Asn1.X509.Qualified.TypeOfBiometricData.GetInstance(e.NextElement());
		// hashAlgorithm
		hashAlgorithm = AlgorithmIdentifier.GetInstance(e.NextElement());
		// biometricDataHash
		biometricDataHash = Asn1OctetString.GetInstance(e.NextElement());
		// sourceDataUri
		if (e.HasMoreElements()) {
			sourceDataUri = Asn1ia5String.GetInstance(e.NextElement());
		}
	}

	public BiometricData(global::Org.BouncyCastle.Asn1.X509.Qualified.TypeOfBiometricData typeOfBiometricData, AlgorithmIdentifier hashAlgorithm, Asn1OctetString biometricDataHash, Asn1ia5String sourceDataUri) {
		this.typeOfBiometricData = typeOfBiometricData;
		this.hashAlgorithm = hashAlgorithm;
		this.biometricDataHash = biometricDataHash;
		this.sourceDataUri = sourceDataUri;
	}

	public BiometricData(global::Org.BouncyCastle.Asn1.X509.Qualified.TypeOfBiometricData typeOfBiometricData, AlgorithmIdentifier hashAlgorithm, Asn1OctetString biometricDataHash) {
		this.typeOfBiometricData = typeOfBiometricData;
		this.hashAlgorithm = hashAlgorithm;
		this.biometricDataHash = biometricDataHash;
		this.sourceDataUri = null;
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.Qualified.TypeOfBiometricData TypeOfBiometricData {
		get {
			return typeOfBiometricData;
		}
	}

	public virtual AlgorithmIdentifier HashAlgorithm {
		get {
			return hashAlgorithm;
		}
	}

	public virtual Asn1OctetString BiometricDataHash {
		get {
			return biometricDataHash;
		}
	}

	/// <remarks>Deprecated. Use <see cref="BiometricData.SourceDataUriIA5"/> instead.</remarks>
	public virtual DerIA5String SourceDataUri {
		get {
			return null == sourceDataUri || sourceDataUri is DerIA5String ? (DerIA5String)sourceDataUri : new DerIA5String(sourceDataUri.String, false);
		}
	}

	public virtual Asn1ia5String SourceDataUriIA5 {
		get {
			return sourceDataUri;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector seq = new Asn1EncodableVector(4);
		seq.Add(typeOfBiometricData);
		seq.Add(hashAlgorithm);
		seq.Add(biometricDataHash);
		if (sourceDataUri != null) {
			seq.Add(sourceDataUri);
		}
		return new DerSequence(seq);
	}
}
