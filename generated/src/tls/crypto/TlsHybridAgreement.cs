namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class TlsHybridAgreement : ITlsAgreement {
	private readonly ITlsCrypto crypto;

	private readonly ITlsAgreement firstAgreement;

	private readonly ITlsAgreement secondAgreement;

	private readonly int peerValueSplit;

	public TlsHybridAgreement(ITlsCrypto crypto, ITlsAgreement firstAgreement, ITlsAgreement secondAgreement, int peerValueSplit) {
		this.crypto = crypto;
		this.firstAgreement = firstAgreement;
		this.secondAgreement = secondAgreement;
		this.peerValueSplit = peerValueSplit;
	}

	public virtual byte[] GenerateEphemeral() {
		byte[] firstEphemeral = firstAgreement.GenerateEphemeral();
		byte[] secondEphemeral = secondAgreement.GenerateEphemeral();
		return Arrays.Concatenate(firstEphemeral, secondEphemeral);
	}

	public virtual void ReceivePeerValue(byte[] peerValue) {
		if (peerValue.Length < peerValueSplit) {
			throw new System.ArgumentException("'peerValue' is too short");
		}
		this.firstAgreement.ReceivePeerValue(Arrays.CopyOfRange(peerValue, 0, peerValueSplit));
		this.secondAgreement.ReceivePeerValue(Arrays.CopyOfRange(peerValue, peerValueSplit, peerValue.Length));
	}

	public virtual ITlsSecret CalculateSecret() {
		ITlsSecret firstSecret = firstAgreement.CalculateSecret();
		ITlsSecret secondSecret = secondAgreement.CalculateSecret();
		return crypto.CreateHybridSecret(firstSecret, secondSecret);
	}
}
