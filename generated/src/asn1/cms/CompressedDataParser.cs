namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using IAsn1SequenceParser = Org.BouncyCastle.Asn1.IAsn1SequenceParser;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IAsn1Convertible = Org.BouncyCastle.Asn1.IAsn1Convertible;

/// <summary>
/// Parser of <see href="https://tools.ietf.org/html/rfc3274">RFC 3274</see> <see cref="CompressedData"/> object.
/// </summary>
/// <remarks>
/// <code>
/// CompressedData ::= SEQUENCE {
///     version CMSVersion,
///     compressionAlgorithm CompressionAlgorithmIdentifier,
///     encapContentInfo EncapsulatedContentInfo
/// }
/// </code>
/// </remarks>
public partial class CompressedDataParser {
	private DerInteger _version;

	private AlgorithmIdentifier _compressionAlgorithm;

	private ContentInfoParser _encapContentInfo;

	public CompressedDataParser(IAsn1SequenceParser seq) {
		this._version = DerInteger.GetInstance(seq.ReadObject());
		if (_version == null) {
			throw new System.IO.IOException("CompressedData missing version");
		}
		IAsn1Convertible alg = seq.ReadObject();
		if (alg == null) {
			throw new System.IO.IOException("CompressedData missing compressionAlgorithm");
		}
		this._compressionAlgorithm = AlgorithmIdentifier.GetInstance(alg.ToAsn1Object());
		IAsn1SequenceParser encap = (IAsn1SequenceParser)seq.ReadObject();
		if (encap == null) {
			throw new System.IO.IOException("CompressedData missing encapContentInfo");
		}
		this._encapContentInfo = new ContentInfoParser(encap);
	}

	public virtual DerInteger Version {
		get {
			return _version;
		}
	}

	public virtual AlgorithmIdentifier CompressionAlgorithmIdentifier {
		get {
			return _compressionAlgorithm;
		}
	}

	public virtual ContentInfoParser EncapContentInfo {
		get {
			return _encapContentInfo;
		}
	}
}
