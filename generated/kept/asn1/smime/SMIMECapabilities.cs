using System;
using System.Collections.Generic;

using Org.BouncyCastle.Asn1.Misc;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Smime
{
    partial class SmimeCapabilities
    {

        /// <summary>Return an <see cref="SmimeCapabilities"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SmimeCapabilities"/>.</returns>
        public static SmimeCapabilities GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SmimeCapabilities(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="SmimeCapabilities"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SmimeCapabilities"/>.</returns>
        public static SmimeCapabilities GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SmimeCapabilities(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /**
         * returns an ArrayList with 0 or more objects of all the capabilities
         * matching the passed in capability Oid. If the Oid passed is null the
         * entire set is returned.
         */
        public IList<SmimeCapability> GetCapabilitiesForOid(DerObjectIdentifier capability)
        {
            var list = new List<SmimeCapability>();
            DoGetCapabilitiesForOid(capability, list);
            return list;
        }

        private void DoGetCapabilitiesForOid(DerObjectIdentifier capability, List<SmimeCapability> list)
        {
            foreach (var element in capabilities)
            {
                SmimeCapability smimeCapability = SmimeCapability.GetInstance(element);
                if (smimeCapability.CapabilityID.Equals(capability))
                {
                    list.Add(smimeCapability);
                }
            }
        }
    }
}
