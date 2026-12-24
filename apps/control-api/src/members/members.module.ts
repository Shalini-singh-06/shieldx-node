import { Module } from '@nestjs/common';
import { OrganizationsModule } from '../organizations/organizations.module';
import { InvitationsController, MembersController } from './members.controller';

@Module({
  imports: [OrganizationsModule],
  controllers: [MembersController, InvitationsController],
})
export class MembersModule {}
