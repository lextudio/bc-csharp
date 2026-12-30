namespace Org.BouncyCastle.Tls;

using Sharpen;

/*
 * Processor interface for an SRP identity.
 */
public partial interface TlsSrpIdentity {
	byte[] GetSrpIdentity();

	byte[] GetSrpPassword();
}
