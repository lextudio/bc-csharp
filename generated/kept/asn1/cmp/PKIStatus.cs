using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.Cmp
{
    /// <summary>The values of the PKIStatus type of RFC 4210.</summary>
    public enum PkiStatus
    {
        /// <summary>The request was granted exactly as asked for.</summary>
        Granted = 0,
        /// <summary>The request was granted with modifications.</summary>
        GrantedWithMods = 1,
        /// <summary>The request was rejected.</summary>
        Rejection = 2,
        /// <summary>The request body has not yet been processed; poll to obtain the result.</summary>
        Waiting = 3,
        /// <summary>The request message contained a warning that a revocation is imminent.</summary>
        RevocationWarning = 4,
        /// <summary>A revocation has occurred.</summary>
        RevocationNotification = 5,
        /// <summary>The key has already been updated for the old certificate of the request.</summary>
        KeyUpdateWarning = 6,
    }
    partial class PkiStatusEncodable
    {

        /// <summary>Return an <see cref="PkiStatusEncodable"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiStatusEncodable"/>.</returns>
        public static PkiStatusEncodable GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PkiStatusEncodable(DerInteger.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PkiStatusEncodable"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiStatusEncodable"/>.</returns>
        public static PkiStatusEncodable GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PkiStatusEncodable(DerInteger.GetTagged(taggedObject, declaredExplicit));

        private PkiStatusEncodable(PkiStatus status)
            : this(DerInteger.ValueOf((int)status))
        {
        }

        /// <summary>Gets the status.</summary>
        public virtual DerInteger Status => this.value;
    }
}
