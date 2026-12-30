using System;

using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.Icao
{
    partial class LdsSecurityObject
    {

        /// <summary>Return an <see cref="LdsSecurityObject"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="LdsSecurityObject"/>.</returns>
        public static LdsSecurityObject GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new LdsSecurityObject(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="LdsSecurityObject"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="LdsSecurityObject"/>.</returns>
        public static LdsSecurityObject GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new LdsSecurityObject(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        private static void CheckDatagroupHashCount(int count)
        {
            if (count < 2 || count > UBDataGroups)
                throw new ArgumentException("wrong size in DataGroupHashValues : not in (2.." + UBDataGroups + ")");
        }

        private static DataGroupHash[] ConvertDataGroupHash(Asn1Sequence seq)
        {
            CheckDatagroupHashCount(seq.Count);

            return seq.MapElements(DataGroupHash.GetInstance);
        }
    }
}
