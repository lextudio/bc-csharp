namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;
using X25519 = Org.BouncyCastle.Math.EC.Rfc7748.X25519;

public sealed partial class X25519PrivateKeyParameters : AsymmetricKeyParameter, Destroyable {
	public static readonly int KeySize = X25519.ScalarSize;

	public static readonly int SecretSize = X25519.PointSize;

	private readonly byte[] data = new byte[KeySize];

	private X25519PublicKeyParameters cachedPublicKey;

	private volatile bool destroyed;

	public X25519PrivateKeyParameters(SecureRandom random) : base(true) {
		X25519.GeneratePrivateKey(random, data);
	}

	public X25519PrivateKeyParameters(byte[] buf) : this(Validate(buf), 0) {
	}

	public X25519PrivateKeyParameters(byte[] buf, int off) : base(true) {
		JavaSystem.Arraycopy(buf, off, data, 0, KeySize);
	}

	public X25519PrivateKeyParameters(System.IO.Stream input) : base(true) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		if (KeySize != Streams.ReadFully(input_, data)) {
			throw new System.IO.EndOfStreamException("EOF encountered in middle of X25519 private key");
		}
	}

	public void Encode(byte[] buf, int off) {
		JavaSystem.Arraycopy(data, 0, buf, off, KeySize);
		// checked after the copy, so a destroy() during the copy is caught; wipe whatever was copied.
		if (destroyed) {
			Arrays.Fill(buf, off, off + KeySize, unchecked((byte)(0)));
			throw new System.InvalidOperationException("key destroyed");
		}
	}

	public byte[] Encoded {
		get {
			byte[] rv = Arrays.Clone(data);
			CheckNotDestroyed();
			return rv;
		}
	}

	public X25519PublicKeyParameters GeneratePublicKey() {
		lock (data) {
			if (null == cachedPublicKey) {
				CheckNotDestroyed();
				byte[] publicKey = new byte[X25519.PointSize];
				X25519.GeneratePublicKey(data, 0, publicKey, 0);
				cachedPublicKey = new X25519PublicKeyParameters(publicKey, 0);
			}
			return cachedPublicKey;
		}
	}

	public void GenerateSecret(X25519PublicKeyParameters publicKey, byte[] buf, int off) {
		CheckNotDestroyed();
		Arrays.ValidateSegment(buf, off, X25519.PointSize);
		byte[] encoded = new byte[X25519.PointSize];
		publicKey.Encode(encoded, 0);
		// computed aside and copied out only once checked, so a failed agreement leaves buf as it was rather than
		// holding the all-zero result
		byte[] secret = new byte[X25519.PointSize];
		try {
			if (!X25519.CalculateAgreement(data, 0, encoded, 0, secret, 0)) {
				throw new System.InvalidOperationException("X25519 agreement failed");
			}
			JavaSystem.Arraycopy(secret, 0, buf, off, X25519.PointSize);
		}
		finally {
			Arrays.Clear(secret);
		}
	}

	/// <summary>
	/// Zeroize the private key. The public key is derived first, so <see cref="X25519PrivateKeyParameters.GeneratePublicKey"/> keeps
	/// working afterwards; the methods using the private key throw <c>IllegalStateException</c>.
	/// </summary>
	public void Destroy() {
		lock (data) {
			if (!destroyed) {
				GeneratePublicKey();
				destroyed = true;
				Arrays.Fill(data, unchecked((byte)(0)));
			}
		}
	}

	public bool IsDestroyed() {
		return destroyed;
	}

	private void CheckNotDestroyed() {
		if (destroyed) {
			throw new System.InvalidOperationException("key destroyed");
		}
	}

	private static byte[] Validate(byte[] buf) {
		if (buf.Length != KeySize) {
			throw new System.ArgumentException("'buf' must have length " + KeySize);
		}
		return buf;
	}
}
