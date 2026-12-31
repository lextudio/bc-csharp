namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;
using X448 = Org.BouncyCastle.Math.EC.Rfc7748.X448;

public sealed partial class X448PrivateKeyParameters : AsymmetricKeyParameter, Destroyable {
	public static readonly int KeySize = X448.ScalarSize;

	public static readonly int SecretSize = X448.PointSize;

	private readonly byte[] data = new byte[KeySize];

	private X448PublicKeyParameters cachedPublicKey;

	private volatile bool destroyed;

	public X448PrivateKeyParameters(SecureRandom random) : base(true) {
		X448.GeneratePrivateKey(random, data);
	}

	public X448PrivateKeyParameters(byte[] buf) : this(Validate(buf), 0) {
	}

	public X448PrivateKeyParameters(byte[] buf, int off) : base(true) {
		JavaSystem.Arraycopy(buf, off, data, 0, KeySize);
	}

	public X448PrivateKeyParameters(System.IO.Stream input) : base(true) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		if (KeySize != Streams.ReadFully(input_, data)) {
			throw new System.IO.EndOfStreamException("EOF encountered in middle of X448 private key");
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

	public X448PublicKeyParameters GeneratePublicKey() {
		lock (data) {
			if (null == cachedPublicKey) {
				CheckNotDestroyed();
				byte[] publicKey = new byte[X448.PointSize];
				X448.GeneratePublicKey(data, 0, publicKey, 0);
				cachedPublicKey = new X448PublicKeyParameters(publicKey, 0);
			}
			return cachedPublicKey;
		}
	}

	public void GenerateSecret(X448PublicKeyParameters publicKey, byte[] buf, int off) {
		CheckNotDestroyed();
		Arrays.ValidateSegment(buf, off, X448.PointSize);
		byte[] encoded = new byte[X448.PointSize];
		publicKey.Encode(encoded, 0);
		// computed aside and copied out only once checked, so a failed agreement leaves buf as it was rather than
		// holding the all-zero result
		byte[] secret = new byte[X448.PointSize];
		try {
			if (!X448.CalculateAgreement(data, 0, encoded, 0, secret, 0)) {
				throw new System.InvalidOperationException("X448 agreement failed");
			}
			JavaSystem.Arraycopy(secret, 0, buf, off, X448.PointSize);
		}
		finally {
			Arrays.Clear(secret);
		}
	}

	/// <summary>
	/// Zeroize the private key. The public key is derived first, so <see cref="X448PrivateKeyParameters.GeneratePublicKey"/> keeps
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
