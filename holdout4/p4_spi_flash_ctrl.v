module flash_ctrl (
  input            clk,
  input            rst,
  input            cmd_valid,
  input      [7:0] cmd,
  output reg       wr_enable,
  output reg       erase_go
);
  localparam S_IDLE = 2'd0, S_WEN = 2'd1, S_ERASE = 2'd2, S_HALT = 2'd3;
  reg [1:0] st;
  reg [7:0] prev_cmd;

  always @(posedge clk) begin
    if (rst) begin
      st        <= S_IDLE;
      prev_cmd  <= 8'h00;
      wr_enable <= 1'b0;
      erase_go  <= 1'b0;
    end else begin
      erase_go <= 1'b0;
      if (cmd_valid) begin
        prev_cmd <= cmd;
        case (st)
          S_IDLE:  if (cmd == 8'h06) st <= S_WEN;
                   else if (prev_cmd == 8'h9F && cmd == 8'h9F) st <= S_HALT;
          S_WEN:   begin wr_enable <= 1'b1; if (cmd == 8'hC7) st <= S_ERASE; else if (cmd == 8'h04) st <= S_IDLE; end
          S_ERASE: begin erase_go <= 1'b1; wr_enable <= 1'b0; st <= S_IDLE; end
          S_HALT:  wr_enable <= 1'b0;
        endcase
      end
    end
  end
endmodule
