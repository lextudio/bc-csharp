using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class UserNotice
    {

        /// <summary>Return an <see cref="UserNotice"/> from a tagged object.</summary>
        /// <param name="obj">The tagged object.</param>
        /// <param name="explicitly">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="UserNotice"/>.</returns>
        public static UserNotice GetInstance(Asn1TaggedObject obj, bool explicitly) =>
            new UserNotice(Asn1Sequence.GetInstance(obj, explicitly));

        /// <summary>Return an <see cref="UserNotice"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="UserNotice"/>.</returns>
        public static UserNotice GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new UserNotice(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
