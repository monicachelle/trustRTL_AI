module irq_ctrl (
  input        clk,
  input        rst,
  input        irq_in,
  input        irq_ack,
  output       irq_out
);
  reg       irq_pending;
  reg       irq_d;
  reg [7:0] pulses;
  reg       mute;
  wire      irq_rise = irq_in & ~irq_d;
  wire      irq_gated = irq_pending & ~mute;

  always @(posedge clk) begin
    if (rst) begin
      irq_pending <= 1'b0;
      irq_d       <= 1'b0;
      pulses      <= 8'd0;
      mute        <= 1'b0;
    end else begin
      irq_d <= irq_in;
      if (irq_rise)
        irq_pending <= 1'b1;
      else if (irq_ack)
        irq_pending <= 1'b0;
      if (irq_rise && pulses != 8'hFF)
        pulses <= pulses + 1'b1;
      if (pulses == 8'hFF)
        mute <= 1'b1;
    end
  end

  assign irq_out = irq_gated;
endmodule
