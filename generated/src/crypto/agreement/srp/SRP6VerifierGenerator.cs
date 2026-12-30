namespace Org.BouncyCastle.Crypto.Agreement.Srp;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Srp6GroupParameters = Org.BouncyCastle.Crypto.Parameters.Srp6GroupParameters;

/*
 * Generates new SRP verifier for user
 */
public partial class Srp6VerifierGenerator {
	protected BigInteger N;

	protected BigInteger g;

	protected IDigest digest;

	protected SecureRandom random;

	public Srp6VerifierGenerator() {
	}

	/*
	 * Initialises generator to create new verifiers
	 * @param N The safe prime to use (see DHParametersGenerator)
	 * @param g The group parameter to use (see DHParametersGenerator)
	 * @param digest The digest to use. The same digest type will need to be used later for the actual authentication
	 * attempt. Also note that the final session key size is dependent on the chosen digest.
	 */
	public virtual void Init(BigInteger N, BigInteger g, IDigest digest) {
		Init(N, g, digest, null);
	}

	/*
	 * Initialises generator to create new verifiers
	 * @param N The safe prime to use (see DHParametersGenerator)
	 * @param g The group parameter to use (see DHParametersGenerator)
	 * @param digest The digest to use. The same digest type will need to be used later for the actual authentication
	 * attempt. Also note that the final session key size is dependent on the chosen digest.
	 * @param random The source used to randomise the private exponent before it is raised, may be null to
	 * take the default from CryptoServicesRegistrar.
	 */
	public virtual void Init(BigInteger N, BigInteger g, IDigest digest, SecureRandom random) {
		this.N = N;
		this.g = g;
		this.digest = digest;
		this.random = random;
	}

	public virtual void Init(Srp6GroupParameters group, IDigest digest) {
		Init(group, digest, null);
	}

	public virtual void Init(Srp6GroupParameters group, IDigest digest, SecureRandom random) {
		Init(group.N, group.G, digest, random);
	}

	/*
	 * Creates a new SRP verifier
	 * @param salt The salt to use, generally should be large and random
	 * @param identity The user's identifying information (eg. username)
	 * @param password The user's password
	 * @return A new verifier for use in future SRP authentication
	 */
	public virtual BigInteger GenerateVerifier(byte[] salt, byte[] identity, byte[] password) {
		BigInteger x = Srp6Utilities.CalculateX(digest, N, salt, identity, password);
		// x is derived from the password, making it the longest lived secret in the protocol, so the
		// exponent is randomised before the variable-time BigInteger.modPow sees it. Raising g to
		// the power N-1 gives 1 by Fermat's little theorem, so the verifier is unchanged.
		BigInteger blindedX = BigIntegers.CreateBlindedExponent(x, N.Subtract(BigIntegers.One), CryptoServicesRegistrar.GetSecureRandom(random));
		return g.ModPow(blindedX, N);
	}
}
