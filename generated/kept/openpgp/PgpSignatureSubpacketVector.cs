using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Bcpg.Sig;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpSignatureSubpacketVector
    {

        /// <summary>Determine whether there is a signature creation time subpacket.</summary>
        /// <returns>true if there is one, false otherwise.</returns>
        public bool HasSignatureCreationTime() => GetSubpacket(SignatureSubpacketTag.CreationTime) != null;

        /// <summary>Determine whether there is a signature expiration time subpacket.</summary>
        /// <returns>true if there is one, false otherwise.</returns>
        public bool HasSignatureExpirationTime() => GetSubpacket(SignatureSubpacketTag.ExpireTime) != null;

        /// <summary>Determine whether there is a key expiration time subpacket.</summary>
        /// <returns>true if there is one, false otherwise.</returns>
        public bool HasKeyExpirationTime() => GetSubpacket(SignatureSubpacketTag.KeyExpireTime) != null;

        /// <summary>Return the policy url.</summary>
        public PolicyUrl PolicyUrl {
        	get {
	            SignatureSubpacket p = GetSubpacket(SignatureSubpacketTag.PolicyUrl);

	            return p == null ? null : new PolicyUrl(p.IsCritical, p.IsLongLength, p.Data);
	        }
        }

        /// <summary>Return the policy urls.</summary>
        public PolicyUrl[] PolicyUrls {
        	get {
	            SignatureSubpacket[] subpackets = GetSubpackets(SignatureSubpacketTag.PolicyUrl);
	            PolicyUrl[] policyUrls = new PolicyUrl[subpackets.Length];
	            for (int i = 0; i < subpackets.Length; i++)
	            {
	                SignatureSubpacket p = subpackets[i];
	                policyUrls[i] = new PolicyUrl(p.IsCritical, p.IsLongLength, p.Data);
	            }
	            return policyUrls;
	        }
        }
    }
}
