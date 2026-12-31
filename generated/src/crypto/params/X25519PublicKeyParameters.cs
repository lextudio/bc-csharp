namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;
using X25519 = Org.BouncyCastle.Math.EC.Rfc7748.X25519;

public sealed partial class X25519PublicKeyParameters : AsymmetricKeyParameter {
	public static readonly int KeySize = X25519.PointSize;

	private readonly byte[] data = new byte[KeySize];

	public X25519PublicKeyParameters(byte[] buf) : this(Validate(buf), 0) {
	}

	public X25519PublicKeyParameters(byte[] buf, int off) : base(false) {
		JavaSystem.Arraycopy(buf, off, data, 0, KeySize);
	}

	public X25519PublicKeyParameters(System.IO.Stream input) : base(false) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		if (KeySize != Streams.ReadFully(input_, data)) {
			throw new System.IO.EndOfStreamException("EOF encountered in middle of X25519 public key");
		}
	}

	public void Encode(byte[] buf, int off) {
		JavaSystem.Arraycopy(data, 0, buf, off, KeySize);
	}

	public byte[] Encoded {
		get {
			return Arrays.Clone(data);
		}
	}

	private static byte[] Validate(byte[] buf) {
		if (buf.Length != KeySize) {
			throw new System.ArgumentException("'buf' must have length " + KeySize);
		}
		return buf;
	}
}
