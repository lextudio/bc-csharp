namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/*
 * FAEST private key: encoded as {@code owfInput || owfKey} (matching the upstream
 * {@code SK_INPUT || SK_KEY} layout). Length matches {@link FaestParameters#getSkSize()}.
 */
public partial class FaestPrivateKeyParameters : AsymmetricKeyParameter {
	private readonly FaestParameters parameters;

	private readonly byte[] privateKey;

	public FaestPrivateKeyParameters(FaestParameters parameters, byte[] privateKey) : base(true) {
		if (privateKey.Length != parameters.GetSkSize()) {
			throw new System.ArgumentException("private key length must be " + parameters.GetSkSize() + ", got " + privateKey.Length);
		}
		this.parameters = parameters;
		this.privateKey = Arrays.Clone(privateKey);
	}

	public virtual byte[] GetPrivateKey() {
		return Arrays.Clone(privateKey);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(privateKey);
	}

	public virtual FaestParameters GetParameters() {
		return parameters;
	}

	/* OWF input (the public OWF argument): first {@code owfInputSize} bytes. */
	internal virtual byte[] GetOwfInput() {
		return Arrays.CopyOfRange(privateKey, 0, parameters.GetOwfInputSize());
	}

	/* OWF key (the secret OWF argument): remaining {@code lambda/8} bytes. */
	internal virtual byte[] GetOwfKey() {
		return Arrays.CopyOfRange(privateKey, parameters.GetOwfInputSize(), privateKey.Length);
	}
}
