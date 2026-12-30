namespace Org.BouncyCastle.Crypto.Parsers;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IKeyParser = Org.BouncyCastle.Crypto.IKeyParser;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;
using X448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PublicKeyParameters;

public partial class XiesPublicKeyParser : IKeyParser {
	private readonly bool isX25519;

	public XiesPublicKeyParser(bool isX25519) {
		this.isX25519 = isX25519;
	}

	public virtual AsymmetricKeyParameter ReadKey(InputStream stream) {
		int size = isX25519 ? 32 : 56;
		byte[] V = new byte[size];
		Streams.ReadFully(stream, V, 0, V.Length);
		// cast due to JVM compatibility
		return isX25519 ? (AsymmetricKeyParameter)(new X25519PublicKeyParameters(V, 0)) : (AsymmetricKeyParameter)(new X448PublicKeyParameters(V, 0));
	}
}
