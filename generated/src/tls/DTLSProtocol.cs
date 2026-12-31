namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public abstract partial class DtlsProtocol {
	protected DtlsProtocol() {
	}

	protected virtual void ProcessFinished(byte[] body, byte[] expected_verify_data) {
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		byte[] verify_data = TlsUtilities.ReadFully(expected_verify_data.Length, buf);
		TlsProtocol.AssertEmpty(buf);
		if (!Arrays.ConstantTimeAreEqual(expected_verify_data, verify_data)) {
			throw new TlsFatalAlert(AlertDescription.handshake_failure);
		}
	}

	protected static void ApplyMaxFragmentLengthExtension(DtlsRecordLayer recordLayer, short maxFragmentLength) {
		if (maxFragmentLength >= 0) {
			if (!MaxFragmentLength.IsValid(maxFragmentLength)) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			int plainTextLimit = 1 << (8 + maxFragmentLength);
			recordLayer.SetPlaintextLimit(plainTextLimit);
		}
	}

	/// <remarks>Deprecated. Will be removed.</remarks>
	protected static short EvaluateMaxFragmentLengthExtension(bool resumedSession, Hashtable<object, object> clientExtensions, Hashtable<object, object> serverExtensions, short alertDescription) {
		return TlsUtilities.ProcessMaxFragmentLengthExtension(resumedSession ? null : clientExtensions, serverExtensions, alertDescription);
	}

	protected static byte[] GenerateCertificate(ITlsContext context, Certificate certificate, OutputStream endPointHash) {
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		certificate.Encode(context, buf, endPointHash);
		return buf.ToByteArray();
	}

	protected static byte[] GenerateSupplementalData(Vector<object> supplementalData) {
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		TlsProtocol.WriteSupplementalData(buf, supplementalData);
		return buf.ToByteArray();
	}

	protected static void SendCertificateMessage(ITlsContext context, DtlsReliableHandshake handshake, Certificate certificate, OutputStream endPointHash) {
		SecurityParameters securityParameters = context.SecurityParametersHandshake;
		if (null != securityParameters.LocalCertificate) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (null == certificate) {
			certificate = Certificate.EmptyChain;
		}
		byte[] certificateBody = GenerateCertificate(context, certificate, endPointHash);
		handshake.SendMessage(HandshakeType.certificate, certificateBody);
		securityParameters.localCertificate = certificate;
	}

	protected static int ValidateSelectedCipherSuite(int selectedCipherSuite, short alertDescription) {
		int encryptionAlgorithm = TlsUtilities.GetEncryptionAlgorithm(selectedCipherSuite);
		if (EncryptionAlgorithm.Null != encryptionAlgorithm) {
			int cipherType = TlsUtilities.GetEncryptionAlgorithmType(encryptionAlgorithm);
			if (cipherType < 0 || CipherType.stream == cipherType) {
				throw new TlsFatalAlert(alertDescription);
			}
		}
		return selectedCipherSuite;
	}
}
