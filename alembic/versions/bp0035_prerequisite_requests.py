"""Backport student prerequisite requests onto the deployed a0011 lineage.

This revision intentionally has a distinct ID from upstream a0013. Reusing
that ID with a different parent would silently skip upstream a0012 later.
"""

from alembic import op

revision = "bp0035_prerequisite_requests"
down_revision = "a0011_oidc_login_states"
branch_labels = None
depends_on = None


def upgrade():
    # Classification must survive deletion of any individual student or request.
    op.execute("""
        CREATE TABLE public.prerequisite_placements (
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            cohort_id uuid NOT NULL,
            track_id uuid NOT NULL,
            required_id uuid NOT NULL,
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (tenant_id, cohort_id),
            FOREIGN KEY (tenant_id,cohort_id) REFERENCES mod_learning.cohorts(tenant_id,id) ON DELETE CASCADE,
            FOREIGN KEY (tenant_id,track_id) REFERENCES mod_learning.tracks(tenant_id,id),
            FOREIGN KEY (tenant_id,required_id) REFERENCES mod_learning.courses(tenant_id,id)
        )
    """)
    op.execute("ALTER TABLE public.prerequisite_placements ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE public.prerequisite_placements FORCE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY placement_tenant ON public.prerequisite_placements
                  USING (tenant_id = public.app_current_tenant_id())
                  WITH CHECK (tenant_id = public.app_current_tenant_id())""")
    op.execute("GRANT SELECT, INSERT ON public.prerequisite_placements TO app_user")
    op.execute("""CREATE INDEX prerequisite_course ON public.prerequisite_placements
                   (tenant_id, required_id, created_at DESC)""")
    op.execute("""
        CREATE TABLE public.prerequisite_requests (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            person_id uuid NOT NULL,
            source_id uuid NOT NULL,
            required_id uuid NOT NULL CHECK (required_id <> source_id),
            status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
            requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            reviewed_by uuid,
            reviewed_at timestamptz,
            rejection_reason varchar(500),
            cohort_id uuid,
            track_id uuid,
            FOREIGN KEY (tenant_id, person_id) REFERENCES parties(tenant_id,id) ON DELETE CASCADE,
            FOREIGN KEY (tenant_id, reviewed_by) REFERENCES parties(tenant_id,id),
            FOREIGN KEY (tenant_id, source_id) REFERENCES mod_learning.courses(tenant_id,id) ON DELETE CASCADE,
            FOREIGN KEY (tenant_id, required_id) REFERENCES mod_learning.courses(tenant_id,id) ON DELETE CASCADE,
            CHECK ((status = 'pending') = (reviewed_at IS NULL)),
            CHECK ((status = 'pending') = (reviewed_by IS NULL))
        )
    """)
    op.execute("""CREATE UNIQUE INDEX prerequisite_pending ON public.prerequisite_requests
                  (tenant_id,person_id,required_id) WHERE status = 'pending'""")
    op.execute("ALTER TABLE public.prerequisite_requests ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE public.prerequisite_requests FORCE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY prerequisite_tenant ON public.prerequisite_requests
                  USING (tenant_id = public.app_current_tenant_id())
                  WITH CHECK (tenant_id = public.app_current_tenant_id())""")
    op.execute("GRANT SELECT, INSERT, UPDATE ON public.prerequisite_requests TO app_user")


def downgrade():
    # A downgrade that removed the classification would expose active internal tracks.
    op.execute("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM public.prerequisite_placements) THEN
            RAISE EXCEPTION 'Retire prerequisite placements before downgrade';
        END IF;
    END $$""")
    op.execute("DROP TABLE public.prerequisite_requests")
    op.execute("DROP TABLE public.prerequisite_placements")
