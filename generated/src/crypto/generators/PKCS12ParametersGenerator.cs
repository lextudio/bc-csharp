namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using PbeParametersGenerator = Org.BouncyCastle.Crypto.PbeParametersGenerator;

/// <summary>Generator for PBE derived keys and ivs as defined by PKCS 12 V1.0.</summary>
/// <remarks>
/// The document this implementation is based on can be found at
///
/// RSA's PKCS12 Page
/// </remarks>
public partial class Pkcs12ParametersGenerator : PbeParametersGenerator {
	public const int KeyMaterial = 1;

	public const int IVMaterial = 2;

	public const int MacMaterial = 3;

	private IDigest digest;

	private int u;

	private int v;

	/// <summary>
	/// Construct a PKCS 12 Parameters generator. This constructor will
	/// accept any digest which also implements ExtendedDigest.
	/// </summary>
	/// <param name="digest">the digest to be used as the source of derived keys.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if an unknown digest is passed in.</remarks>
	public Pkcs12ParametersGenerator(IDigest digest) {
		this.digest = digest;
		if (digest is IExtendedDigest) {
			u = digest.GetDigestSize();
			v = ((IExtendedDigest)digest).ByteLength;
		}
		else {
			throw new System.ArgumentException("Digest " + digest.AlgorithmName + " unsupported");
		}
	}

	/// <summary>
	/// add a + b + 1, returning the result in a. The a value is treated
	/// as a BigInteger of length (b.length * 8) bits. The result is
	/// modulo 2^b.length in case of overflow.
	/// </summary>
	private void Adjust(byte[] a, int aOff, byte[] b) {
		int x = (b[b.Length - 1] & 0xff) + (a[aOff + b.Length - 1] & 0xff) + 1;
		a[aOff + b.Length - 1] = (byte)x;
		x >>>= 8;
		for (int i = b.Length - 2; i >= 0; i--) {
			x += (b[i] & 0xff) + (a[aOff + i] & 0xff);
			a[aOff + i] = (byte)x;
			x >>>= 8;
		}
	}

	/// <summary>generation of a derived key ala PKCS12 V1.0.</summary>
	private byte[] GenerateDerivedKey(int idByte, int n) {
		byte[] D = new byte[v];
		byte[] dKey = new byte[n];
		for (int i = 0; i != D.Length; i++) {
			D[i] = (byte)idByte;
		}
		byte[] S;
		if ((mSalt != null) && (mSalt.Length != 0)) {
			S = new byte[v * ((mSalt.Length + v - 1) / v)];
			for (int i = 0; i != S.Length; i++) {
				S[i] = mSalt[i % mSalt.Length];
			}
		}
		else {
			S = new byte[0];
		}
		byte[] P;
		if ((mPassword != null) && (mPassword.Length != 0)) {
			P = new byte[v * ((mPassword.Length + v - 1) / v)];
			for (int i = 0; i != P.Length; i++) {
				P[i] = mPassword[i % mPassword.Length];
			}
		}
		else {
			P = new byte[0];
		}
		byte[] I = new byte[S.Length + P.Length];
		JavaSystem.Arraycopy(S, 0, I, 0, S.Length);
		JavaSystem.Arraycopy(P, 0, I, S.Length, P.Length);
		byte[] B = new byte[v];
		int c = (n + u - 1) / u;
		byte[] A = new byte[u];
		for (int i = 1; i <= c; i++) {
			digest.BlockUpdate(D, 0, D.Length);
			digest.BlockUpdate(I, 0, I.Length);
			digest.DoFinal(A, 0);
			for (int j = 1; j < mIterationCount; j++) {
				digest.BlockUpdate(A, 0, A.Length);
				digest.DoFinal(A, 0);
			}
			for (int j = 0; j != B.Length; j++) {
				B[j] = A[j % A.Length];
			}
			for (int j = 0; j != I.Length / v; j++) {
				Adjust(I, j * v, B);
			}
			if (i == c) {
				JavaSystem.Arraycopy(A, 0, dKey, (i - 1) * u, dKey.Length - ((i - 1) * u));
			}
			else {
				JavaSystem.Arraycopy(A, 0, dKey, (i - 1) * u, A.Length);
			}
		}
		return dKey;
	}

	/// <summary>
	/// Generate a key parameter derived from the password, salt, and iteration
	/// count we are currently initialised with.
	/// </summary>
	/// <param name="keySize">the size of the key we want (in bits)</param>
	/// <returns>a KeyParameter object.</returns>
	public override ICipherParameters GenerateDerivedParameters(int keySize) {
		keySize = keySize / 8;
		byte[] dKey = GenerateDerivedKey(KeyMaterial, keySize);
		return new KeyParameter(dKey, 0, keySize);
	}

	/// <summary>
	/// Generate a key with initialisation vector parameter derived from
	/// the password, salt, and iteration count we are currently initialised
	/// with.
	/// </summary>
	/// <param name="keySize">the size of the key we want (in bits)</param>
	/// <param name="ivSize">the size of the iv we want (in bits)</param>
	/// <returns>a ParametersWithIV object.</returns>
	public override ICipherParameters GenerateDerivedParameters(int keySize, int ivSize) {
		keySize = keySize / 8;
		ivSize = ivSize / 8;
		byte[] dKey = GenerateDerivedKey(KeyMaterial, keySize);
		byte[] iv = GenerateDerivedKey(IVMaterial, ivSize);
		return new ParametersWithIV(new KeyParameter(dKey, 0, keySize), iv, 0, ivSize);
	}

	/// <summary>
	/// Generate a key parameter for use with a MAC derived from the password,
	/// salt, and iteration count we are currently initialised with.
	/// </summary>
	/// <param name="keySize">the size of the key we want (in bits)</param>
	/// <returns>a KeyParameter object.</returns>
	public override ICipherParameters GenerateDerivedMacParameters(int keySize) {
		keySize = keySize / 8;
		byte[] dKey = GenerateDerivedKey(MacMaterial, keySize);
		return new KeyParameter(dKey, 0, keySize);
	}
}
