namespace Org.BouncyCastle.Crypto.Parsers;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using IKeyParser = Org.BouncyCastle.Crypto.IKeyParser;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public partial class EciesPublicKeyParser : IKeyParser {
	private ECDomainParameters ecParams;

	public EciesPublicKeyParser(ECDomainParameters ecParams) {
		this.ecParams = ecParams;
	}

	public virtual AsymmetricKeyParameter ReadKey(InputStream stream) {
		int first = stream.Read();
		if (first < 0) {
			throw new System.IO.EndOfStreamException();
		}
		// Decode the public ephemeral key
		bool compressed;
		switch (first) {
		case 0x00:
			// infinity
			throw new System.IO.IOException("Sender's public key invalid.");
		case 0x02:
		// compressed
		case 0x03:
			// Byte length calculated as in ECPoint.getEncoded();
			compressed = true;
			break;
		case 0x04:
		// uncompressed or
		case 0x06:
		// hybrid
		case 0x07:
			// Byte length calculated as in ECPoint.getEncoded();
			compressed = false;
			break;
		default:
			throw new System.IO.IOException("Sender's public key has invalid point encoding type: 0x" + global::Org.BouncyCastle.Utilities.Strings.ToUpperCase(Integer.ToHexString(0x100 | first).Substring(1)));
		}
		ECCurve curve = ecParams.Curve;
		int encodingLength = curve.GetAffinePointEncodingLength(compressed);
		byte[] V = new byte[encodingLength];
		V[0] = (byte)first;
		int readLength = encodingLength - 1;
		if (Streams.ReadFully(stream, V, 1, readLength) != readLength) {
			throw new System.IO.EndOfStreamException();
		}
		return new ECPublicKeyParameters(curve.DecodePoint(V), ecParams);
	}
}
