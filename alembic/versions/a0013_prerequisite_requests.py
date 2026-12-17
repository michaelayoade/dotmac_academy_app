"""Student requests for enrollment in a missing prerequisite."""

from alembic import op

revision = "a0013_prerequisite_requests"
down_revision = "a0012_activation_definer_pgtemp"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE TABLE public.prerequisite_requests (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            person_id uuid NOT NULL,
            source_id uuid NOT NULL,
            required_id uuid NOT NULL CHECK (required_id <> source_id),
            status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
            requested_at timestamptz NOT NULL DEFAULT now(),
            reviewed_by uuid,
            reviewed_at timestamptz,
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
    op.execute("DROP TABLE public.prerequisite_requests")
