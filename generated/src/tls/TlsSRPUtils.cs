namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using Integers = Org.BouncyCastle.Utilities.Integers;

public partial class TlsSrpUtilities {
	public static readonly int? EXT_SRP = Integers.ValueOf(ExtensionType.srp);

	public static void AddSrpExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, byte[] identity) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_SRP, CreateSrpExtension(identity));
	}

	public static byte[] GetSrpExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_SRP);
		return extensionData == null ? null : ReadSrpExtension(extensionData);
	}

	public static byte[] CreateSrpExtension(byte[] identity) {
		if (identity == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return TlsUtilities.EncodeOpaque8(identity);
	}

	public static byte[] ReadSrpExtension(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		return TlsUtilities.DecodeOpaque8(extensionData, 1);
	}

	public static BigInteger ReadSrpParameter(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		return new BigInteger(1, TlsUtilities.ReadOpaque16(input_, 1));
	}

	public static void WriteSrpParameter(BigInteger x, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteOpaque16(BigIntegers.AsUnsignedByteArray(x), output_);
	}

	public static bool IsSrpCipherSuite(int cipherSuite) {
		switch (TlsUtilities.GetKeyExchangeAlgorithm(cipherSuite)) {
		case KeyExchangeAlgorithm.SRP:
		case KeyExchangeAlgorithm.SRP_DSS:
		case KeyExchangeAlgorithm.SRP_RSA:
			return true;
		default:
			return false;
		}
	}
}
