using System;
using System.Collections.Generic;

using Org.BouncyCastle.Bcpg.Sig;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpSignatureSubpacketGenerator
    {

        /// <summary>Add a policy URL subpacket.</summary>
        /// <param name="isCritical">true if the subpacket is critical.</param>
        /// <param name="policyUrl">The policy URL.</param>
        public void AddPolicyUrl(bool isCritical, string policyUrl)
        {
            packets.Add(new PolicyUrl(isCritical, policyUrl));
        }
    }
}
