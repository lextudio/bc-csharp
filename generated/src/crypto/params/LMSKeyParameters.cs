namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public abstract partial class LmsKeyParameters : AsymmetricKeyParameter, IEncodable {
	protected LmsKeyParameters(bool isPrivateKey) : base(isPrivateKey) {
	}

	public abstract byte[] GetEncoded();

	//
	// The RFC 8554 sec. 3.1 encoding primitives the key classes build their encodings from.
	//
	internal static void U32str(int n, ByteArrayOutputStream @out) {
		@out.Write(Pack.IntToBigEndian(n), 0, 4);
	}

	internal static void U64str(long n, ByteArrayOutputStream @out) {
		@out.Write(Pack.LongToBigEndian(n), 0, 8);
	}

	internal static void Bytes(byte[] data, ByteArrayOutputStream @out) {
		@out.Write(data, 0, data.Length);
	}
}
