namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>Processor interface for an SRP identity.</summary>
public partial interface ITlsSrpIdentity {
	byte[] SrpIdentity { get; }

	byte[] SrpPassword { get; }
}
