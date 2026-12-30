namespace Org.BouncyCastle.Crypto.Parsers;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DHParameters = Org.BouncyCastle.Crypto.Parameters.DHParameters;
using DHPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPublicKeyParameters;
using IKeyParser = Org.BouncyCastle.Crypto.IKeyParser;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public partial class DhiesPublicKeyParser : IKeyParser {
	private DHParameters dhParams;

	public DhiesPublicKeyParser(DHParameters dhParams) {
		this.dhParams = dhParams;
	}

	public virtual AsymmetricKeyParameter ReadKey(InputStream stream) {
		byte[] V = new byte[(dhParams.P.BitLength() + 7) / 8];
		Streams.ReadFully(stream, V, 0, V.Length);
		return new DHPublicKeyParameters(new BigInteger(1, V), dhParams);
	}
}
