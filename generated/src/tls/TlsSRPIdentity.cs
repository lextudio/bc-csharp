namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/*
 * Processor interface for an SRP identity.
 */
public partial interface TlsSrpIdentity {
	byte[] GetSrpIdentity();

	byte[] GetSrpPassword();
}
