namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class TlsHybridAgreement : TlsAgreement {
	private readonly TlsCrypto crypto;

	private readonly TlsAgreement firstAgreement;

	private readonly TlsAgreement secondAgreement;

	private readonly int peerValueSplit;

	public TlsHybridAgreement(TlsCrypto crypto, TlsAgreement firstAgreement, TlsAgreement secondAgreement, int peerValueSplit) {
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

	public virtual TlsSecret CalculateSecret() {
		TlsSecret firstSecret = firstAgreement.CalculateSecret();
		TlsSecret secondSecret = secondAgreement.CalculateSecret();
		return crypto.CreateHybridSecret(firstSecret, secondSecret);
	}
}
